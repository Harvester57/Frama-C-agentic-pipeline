/*@ requires a == 2147483520.0f; */
int f(float a) { return (int)(a + 64.0f); }

/*@ requires d == 9223372036854774784.0; */
long long g(double d) { return (long long)(d + 512.0); }

/*@ requires a == 2147483520.0f; */
int ctrl(float a) { float t = a + 64.0f; return (int)t; }
