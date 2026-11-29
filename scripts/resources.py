#!/usr/bin/env python3
"""
Resource measurement, job sizing and leasing for the Frama-C pipeline (stdlib only).

The pipeline never assumes a machine size: every decision re-measures what this process may
actually use (cgroup v1/v2 limits walked up the hierarchy, CPU affinity and cpusets,
/proc/meminfo, Slurm allocations, user caps, the container engine's own view), so CPUs or
memory added to or removed from the node take effect on the next job.

Stable API (other scripts depend on it):
  job_budget()        -> Budget(cpus, mem_mb, source)  this job's CPUs and memory
  wp_parallelism()    -> int   -wp-par for a WP run under the current budget
  fuzz_workers()      -> int   LibFuzzer workers under the current budget
  pool_budget()       -> Budget  the whole pool (FRAMAC_POOL_* from the host broker, else the probe)
  recommend()         -> dict  pool, make_jobs, max_agents, per-class nominal grants, warnings
  infer_class(cmd)    -> str   job class of a container command line
  probe(scope)        -> Pool  the full measurement: sources, reserve, topology, engine view, warnings
  CLASSES[name]       -> JobClass

Leases (one protocol, two brokers):
  run     container broker: CPU+memory sub-leases inside one container (Make recipes)
  exec    host broker: one lease per container, sizing the `<engine> run` command line
  record  per-container usage (called by scripts/container_entry.sh) -> state/resource-history/
  status / gc   list leases / reclaim the leases of dead holders
  probe   the full measurement, for troubleshooting

Knobs: FRAMAC_POOL_CPUS / FRAMAC_POOL_MEMORY (caps), FRAMAC_RESERVE_CPUS / FRAMAC_RESERVE_MEMORY
(absolute or N%), FRAMAC_PIN=auto|on|off, FRAMAC_BROKER_DIR, FRAMAC_CACHE_DIR (or 'off'),
FRAMAC_CACHE_VOLUME=auto|on|off (shared cache in the named volume framac-cache-<repo key> instead of a
bind mount; auto when the engine runs in a VM or is remote, or the cache dir is on a network fs),
FRAMAC_ALLOW_UNENFORCED_LIMITS=1, FRAMAC_MAX_AGENTS, FRAMAC_RESOURCES_VERBOSE=1. Containers receive
FRAMAC_JOB_CPUS/_MEM_MB/_CLASS[/_KEY], FRAMAC_POOL_CPUS/_MEM_MB, FRAMAC_IMAGE_ID, FRAMAC_CACHE_MODE,
FRAMAC_LEASE_ID and FRAMAC_LEASE_WAITED_S (seconds the host lease was queued, so effort budgets such as
the prover's wall budget can leave queue time out) and, when the shared store is mounted,
FRAMAC_SHARED_CACHE_DIR. Test hooks: FRAMAC_PROBE_ROOT (fake
/proc and /sys tree), FRAMAC_PROBE_MEMO_S (probe memo, default 5 s).

Tool limits that decide results are fixed (WP_MEMLIMIT_MB, FUZZ_RSS_LIMIT_MB): hardware
changes how many provers or fuzz workers run at once, never what a single one may use, so
proofs and findings do not depend on the machine.
"""

from __future__ import annotations

# ruff: noqa: F401
import argparse
import json
import shutil
import subprocess
import sys
from dataclasses import asdict
from pathlib import Path

from patterns import parse_mem
from resources_broker import (
    _LEASE_ID_RE,
    _MANAGED_FLAGS,
    CORE_ULIMIT_ARGS,
    Broker,
    FileLock,
    Grant,
    Lease,
    PinPlan,
    _cpuset_placer,
    _default_engine,
    _entry_runs_target_code,
    _fit,
    _lock_fd,
    _mem_for,
    _mem_need,
    _min_need,
    _norm_run_dir,
    _queue,
    _run_dir_conflict,
    allocate_cpuset,
    build_engine_argv,
    build_engine_update_argv,
    fcntl,
    lock_is_held,
    msvcrt,
    new_lease_id,
    pin_plan,
    plan_grant,
    queue_position,
    rebalance_grants,
)
from resources_exec import (
    _AGENT_SCRATCH_RE,
    _CREDITED_LEASES_KEPT,
    _IGNORE_PROVER_BUDGET_RE,
    _NON_WP_HEAVY_TOOL_RE,
    _PARENT_ORCH_CMD_RE,
    _PROVER_BUDGET_FILENAME,
    _REPO_PARTITION_RE,
    _RUN_WP_CMD_RE,
    CachePlan,
    _cache_plan,
    _command_texts_for_budget,
    _credit_prover_budget_lease_wait,
    _file_sig,
    _forward_signals,
    _locate_prover_budget_path,
    _output_rc,
    _prover_budget_already_exhausted,
    _record_run_history,
    _run_child,
    _run_engine,
    _scratch_budget_from_path_parts,
    _shell_rc,
    _split_dashdash,
    _status,
    _strip_shell_comments,
    cache_partition,
    cache_volume_name,
    cache_volume_wanted,
    cmd_exec,
    cmd_record,
    cmd_run,
    container_broker_dir,
    ensure_cache_volume,
    host_broker_dir,
    oom_evidence,
    oom_kills_during,
    prepare_broker_dir,
    retry_memory,
)
from resources_probe import (
    _ENGINE_MEMO,
    _MIB,
    _NETWORK_FS,
    _PROBE_ENV,
    _PROBE_LOCK,
    _PROBE_MEMO,
    _TOPO_MEMO,
    _UNLIMITED_BYTES,
    AGENT_DUTY,
    CLASSES,
    CONTAINER_CACHE_MOUNT,
    CONTAINER_RUN_DIR,
    DEFAULT_MAX_AGENTS,
    DEFAULT_ORPHAN_GRACE_S,
    DEFAULT_PIDS_LIMIT,
    ENGINE_INFO_MAX_AGE_S,
    EVA_SHARD_MEM_FLOOR_SHARE,
    FRAMAC_KERNEL_RESERVE_MB,
    FUZZ_RSS_LIMIT_MB,
    FUZZ_RSS_SAFETY_MARGIN,
    FUZZ_RSS_WORKER_FLOOR_MB,
    FUZZ_SPIKE_CUSHION_MB,
    FUZZ_WORKER_OVERHEAD_MB,
    HISTORY_DIR,
    PROBE_MEMO_S,
    WP_MEMLIMIT_MB,
    WP_NOMINAL_CPUS,
    Budget,
    CgroupView,
    EngineInfo,
    JobClass,
    Mount,
    Pool,
    _affinity_count,
    _ancestors,
    _bytes_mb,
    _cfs_quota,
    _cgroup_working_set_mb,
    _cpu_max,
    _env_float,
    _env_int,
    _fmt_cpus,
    _int,
    _is_real_root,
    _join,
    _kv,
    _l3_cpus,
    _leaf_dir,
    _load_json,
    _memo_seconds,
    _orphan_killer,
    _parse_bytes,
    _probe,
    _probe_root,
    _read,
    _read_file,
    _remote_url,
    _reserve_amount,
    _retry_os,
    _say,
    _unescape,
    _unlink,
    _utc_now,
    _windows_memory,
    _windows_remote_path,
    _write_json,
    affinity_cpu_ids,
    cgroup_current_mem_mb,
    cgroup_stats,
    cgroup_view,
    container_running,
    cpu_topology,
    engine_info,
    format_cpu_list,
    fs_type,
    host_memory,
    in_container,
    is_network_fs,
    is_wsl2,
    kill_container,
    machine_cpus,
    meminfo_mb,
    orphan_grace_s,
    parse_cpu_list,
    parse_engine_info,
    parse_mountinfo,
    parse_slurm_cpus_per_node,
    probe,
    read_cgroup_oom_kills,
    read_psi,
    selinux_enforcing,
    slurm_limits,
)
from resources_sizing import (
    _CLASS_PATTERNS,
    _DYNAMIC_MAKE_PREFIXES,
    _DYNAMIC_MAKE_TARGETS,
    _EVA_HARNESS_DIR,
    _EVA_SHARD_DIR,
    _EVA_SHARD_KEY_RE,
    _HISTORY_KEEP,
    _MAKE_VALUE_OPTIONS,
    _MODEL_MAX_BYTES,
    _OFF_VALUES,
    _PIPELINE_SCRIPTS,
    _SCRIPT_VAR_RE,
    _SHARED_HISTORY_SUBDIR,
    _SHELL_DELIMS,
    _SHELL_SHEBANG_RE,
    _STATIC_MAKE_PREFIXES,
    CACHE_RW_ALLOWLIST,
    EACSL_BUILD_MARGIN,
    MODEL_RECORD_WINDOW_S,
    PHASE0_MODEL,
    SCRATCH_WORK_PREFIX,
    WORK_TREE_PREFIX,
    _command_sources_argv,
    _cpu_bounds,
    _enrich_eva_record,
    _eva_harness_digest,
    _eva_harness_mtime,
    _eva_history_estimate,
    _eva_shard_plan_digest,
    _eva_shard_share,
    _extract_script_paths,
    _history_record_value,
    _is_peer_eva_shard,
    _is_static_make_target,
    _iter_command_texts,
    _load_eva_shard_plan,
    _make_targets,
    _match_class_patterns,
    _model_container_peak,
    _parse_eva_shard_key,
    _parse_ts,
    _prune_history_dir,
    _shared_history_dirs,
    _tree_relative,
    _unwrap_command,
    cache_mount_mode,
    command_sources,
    enforced_memory_mb,
    expand_script_var,
    first_build_estimate,
    fuzz_explore_judge_enabled,
    fuzz_worker_mem_mb,
    fuzz_workers,
    fuzz_workers_from_rss,
    history_estimate,
    history_run_dir,
    infer_class,
    is_known_static_command,
    job_budget,
    nominal_grant,
    pool_budget,
    recommend,
    wp_parallelism,
    write_history,
)
from sandbox_exec import CORE_LIMIT_BYTES


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] == "run":
        return cmd_run(argv[1:])
    if argv and argv[0] == "exec":
        return cmd_exec(argv[1:])
    parser = argparse.ArgumentParser(description="Measure resources, size pipeline jobs and lease them.")
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("budget", help="This job's CPUs and memory")
    p_rec = sub.add_parser("recommend", help="Sizing hints for skills, Make and the scheduler")
    p_rec.add_argument("--max-agents", type=int, default=None)
    p_rec.add_argument("--field", default=None, help="Print one top-level field (e.g. make_jobs, max_agents)")
    p_cls = sub.add_parser("classify", help="Job class of a command line")
    p_cls.add_argument("command")
    p_probe = sub.add_parser("probe", help="Full measurement of the pool (sources, reserve, topology, engine view)")
    p_probe.add_argument("--scope", choices=["host", "container", "auto"], default="auto")
    p_probe.add_argument("--engine", default=None, help="Container engine to query (host scope)")
    p_probe.add_argument("--run-dir", default=None)
    p_probe.add_argument("--summary", action="store_true", help="Print the compact run-metadata summary only")
    p_record = sub.add_parser("record", help="Record this container's usage (used by container_entry.sh)")
    p_record.add_argument("--rc", type=int, required=True, help="Exit code to record and return")
    p_record.add_argument("--class", dest="cls", default=None)
    p_record.add_argument("--key", default=None)
    for name, text in (("status", "List leases and tickets"), ("gc", "Reclaim the leases of dead holders")):
        p = sub.add_parser(name, help=text)
        p.add_argument("--scope", choices=["host", "container", "auto"], default="auto")
        p.add_argument("--broker-dir", default=None)
        p.add_argument(
            "--engine",
            default=None,
            help="Engine whose view sizes the host pool (default: FRAMAC_CONTAINER_ENGINE, docker, podman)",
        )
    p_reb = sub.add_parser("rebalance", help="Grow running elastic container leases into free pool resources")
    p_reb.add_argument("--broker-dir", default=None)
    p_reb.add_argument("--engine", default=None)
    p_reb.add_argument("--dry-run", action="store_true")
    sub.add_parser("run", help="Container broker: run --class C [--key K] [--output P] -- cmd...")
    sub.add_parser("exec", help="Host broker: exec [--class C] --run-dir R [...] -- <engine> run ...")
    args = parser.parse_args(argv)
    if args.cmd == "budget":
        out: object = asdict(job_budget())
    elif args.cmd == "recommend":
        rec = recommend(args.max_agents)
        if args.field:
            print(
                rec.get(args.field)
                if not isinstance(rec.get(args.field), (dict, list))
                else json.dumps(rec.get(args.field))
            )
            return 0
        out = rec
    elif args.cmd == "classify":
        out = {"class": infer_class(args.command)}
    elif args.cmd == "probe":
        scope = args.scope if args.scope != "auto" else ("container" if in_container() else "host")
        engine = (shutil.which(args.engine) or args.engine) if args.engine else None
        pool = probe(scope, engine=engine, run_dir=args.run_dir, broker_dir=host_broker_dir() if engine else None)
        out = pool.summary() if args.summary else pool.to_dict()
    elif args.cmd == "record":
        return cmd_record(args.rc, args.cls, args.key)
    elif args.cmd == "rebalance":
        bdir = Path(args.broker_dir) if args.broker_dir else host_broker_dir()
        eng_bin = (shutil.which(args.engine) or args.engine) if args.engine else _default_engine()
        eng_obj = engine_info(eng_bin, cache_dir=bdir) if eng_bin else None
        broker = Broker(
            bdir,
            lambda: probe("host", engine=eng_obj or eng_bin, broker_dir=bdir),
            container_alive=lambda e: container_running(str(e.get("engine") or eng_bin or "docker"), e["id"]),
            container_kill=_orphan_killer(eng_bin or "docker"),
            orphan_grace_s=orphan_grace_s() or 0.0,
            log=sys.stderr,
        )
        out = {"rebalanced": broker.rebalance(eng=eng_obj, dry_run=args.dry_run)}
    else:
        out = _status(args.scope, args.broker_dir, gc=args.cmd == "gc", engine=args.engine)
    print(json.dumps(out, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
