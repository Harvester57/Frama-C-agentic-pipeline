/*@ requires \valid(a + (0..9));
    assigns \nothing;
    ensures drop_offset: !\separated(a + 2, (a + 5) + (0..));
    ensures closed_vset: !\separated(a + 0, a + (1..));
*/
void f(int *a) {
}
