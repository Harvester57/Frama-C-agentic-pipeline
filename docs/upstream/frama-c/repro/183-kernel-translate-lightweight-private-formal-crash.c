void f(int __attribute__((private)) key) { (void)key; }
int main(void) { f(1); return 0; }
