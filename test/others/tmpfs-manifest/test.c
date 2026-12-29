/* Round trip of a tmpfs image, and images which try to get out of the target. */
#define _GNU_SOURCE
#include <assert.h>
#include <sys/mman.h>
#include "../../../criu/tmpfs-manifest.c"

static void add(struct manifest *m, const char *name, const char *link, char type, const char *data)
{
	size_t len = data ? strlen(data) : 0;

	assert(!add_header(m, name, link, type, 0755, getuid(), getgid(), len, 1, 0));
	if (len)
		assert(!manifest_add(m, data, len));
}

static int restore(struct manifest *m, const char *target)
{
	int fd = memfd_create("img", 0), ret;

	assert(!manifest_add(m, NULL, 2 * TAR_BLOCK));
	assert(!write_stored_gzip(m, fd));
	ret = tmpfs_manifest_restore(fd, target);
	close(fd);
	free(m->buf);
	memset(m, 0, sizeof(*m));
	return ret;
}

int main(void)
{
	char top[] = "/tmp/tmpfs-manifest-XXXXXX", cmd[256];
	struct manifest m = {};
	struct stat st;

	assert(mkdtemp(top) && !chdir(top));
	assert(!mkdir("in", 0700) && !mkdir("out", 0700) && !mkdir("victim", 0700));

	add(&m, "./d/", NULL, '5', NULL);
	add(&m, "./d/f", NULL, '0', "ok");
	add(&m, "./l", "d/f", '2', NULL);
	assert(!restore(&m, "out"));
	assert(!stat("out/l", &st) && st.st_size == 2);

	/* a file and a directory reached through a symlink */
	add(&m, "./a", "../victim", '2', NULL);
	add(&m, "./a/f", NULL, '0', "no");
	assert(restore(&m, "in") < 0 && access("victim/f", F_OK));
	add(&m, "./a/d/", NULL, '5', NULL);
	assert(restore(&m, "in") < 0 && access("victim/d", F_OK));

	/* a directory entry over a symlink must not change what it points to */
	add(&m, "./a/", NULL, '5', NULL);
	assert(restore(&m, "in") < 0);
	assert(!stat("victim", &st) && (st.st_mode & 07777) == 0700);

	assert(!chdir("/"));
	snprintf(cmd, sizeof(cmd), "rm -rf %s", top);
	assert(!system(cmd));
	puts("ok");
	return 0;
}
