#include <limits.h>
#include <stdbool.h>
#include <dirent.h>
#include <unistd.h>
#define BUILD_BUG_ON(c) ((void)sizeof(char[1 - 2 * !!(c)]))
#define round_up(x, a) (((x) + (a) - 1) / (a) * (a))
#define min_t(t, a, b) ((t)(a) < (t)(b) ? (t)(a) : (t)(b))
#define write_all(fd, p, n) write(fd, p, n)
#define read_all(fd, p, n) read(fd, p, n)
#define close_safe(fd) do { if (*(fd) >= 0) { close(*(fd)); *(fd) = -1; } } while (0)
static inline bool dir_dots(const struct dirent *de)
{
	return de->d_name[0] == '.' && (!de->d_name[1] || (de->d_name[1] == '.' && !de->d_name[2]));
}
