#include <stdio.h>
#define pr_perror(...) (fprintf(stderr, __VA_ARGS__), fprintf(stderr, "\n"))
#define pr_err(...) fprintf(stderr, __VA_ARGS__)
