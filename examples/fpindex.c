/* indexed FP test */

/*
    cc fpindex
    asm32 fpindex_a
    link fpindex,fpindex_a c,pas
*/

#include <stdio.h>

extern int a_i[4];
extern float a_f[4];
extern double a_d[4];

extern int asm_i(i);
extern float asm_f(i);
extern double asm_d(i);

int c_i(i)
int i;
{
    return a_i[i];
}

float c_f(i)
int i;
{
    return a_f[i];
}

double c_d(i)
int i;
{
    return a_d[i];
}

void main()
{
    int i;

    for (i = 0; i < 4; i++) {
        printf("  c: %d %d %f %f\n", i, c_i(i), c_f(i), c_d(i));
        printf("asm: %d %d %f %f\n", i, asm_i(i), asm_f(i), asm_d(i));
    }
}
