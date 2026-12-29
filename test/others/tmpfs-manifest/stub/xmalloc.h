#include <stdlib.h>
#define xmalloc malloc
#define xzalloc(n) calloc(1, n)
#define xfree free
static inline int xrealloc_safe(char **p, size_t n)
{
	char *q = realloc(*p, n);

	if (q)
		*p = q;
	return q ? 0 : -1;
}
