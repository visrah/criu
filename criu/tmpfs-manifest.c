/*
 * In-process dump and restore of tiny tmpfs mounts.
 *
 * A container has a few tmpfs mounts (/dev, the masked paths) which hold
 * nothing but directories, device nodes and symlinks. Running tar and gzip for
 * each of them costs several milliseconds on every dump and restore. When the
 * content is small and plain it is stored as a manifest instead. Anything else
 * still goes through tar, and restore tells the two apart by the magic.
 */
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/xattr.h>

#include "log.h"
#include "util.h"
#include "xmalloc.h"
#include "tmpfs-manifest.h"

#define MANIFEST_MAGIC	   "CRTMPFS1"
#define MANIFEST_MAGIC_LEN 8

/* Above these limits tar (and its compression) is the better tool. */
#define MANIFEST_MAX_DATA    (64 * 1024)
#define MANIFEST_MAX_ENTRIES 512

struct manifest_entry {
	uint32_t mode;
	uint32_t uid;
	uint32_t gid;
	uint32_t path_len; /* including the terminating zero */
	uint32_t data_len;
	uint32_t pad;
	uint64_t rdev;
	int64_t mtime_sec;
	int64_t mtime_nsec;
};

struct manifest {
	char *buf;
	size_t len, size;
	size_t data;
	unsigned int entries;
	dev_t dev;
};

static int manifest_add(struct manifest *m, const void *p, size_t len)
{
	if (m->len + len > m->size) {
		size_t size = (m->len + len) * 2;

		if (xrealloc_safe(&m->buf, size))
			return -1;
		m->size = size;
	}
	memcpy(m->buf + m->len, p, len);
	m->len += len;
	return 0;
}

/* The attributes tar is told to keep. Such files are left to tar. */
static int has_kept_xattrs(int dfd, const char *name)
{
	char path[64], list[1024], *p;
	ssize_t len;
	int fd;

	fd = openat(dfd, name, O_PATH | O_NOFOLLOW | O_CLOEXEC);
	if (fd < 0)
		return -1;
	snprintf(path, sizeof(path), "/proc/self/fd/%d", fd);
	len = listxattr(path, list, sizeof(list));
	close(fd);
	if (len < 0)
		return errno == ENOTSUP ? 0 : 1;

	for (p = list; p < list + len; p += strlen(p) + 1) {
		if (!strncmp(p, "user.", 5) || !strncmp(p, "system.posix_acl_", 17) ||
		    !strcmp(p, "security.capability"))
			return 1;
	}
	return 0;
}

/*
 * Returns 0 when the entry was added, 1 when the tree needs tar and -1 on
 * error.
 */
static int collect_entry(struct manifest *m, int dfd, const char *name, const char *path)
{
	struct manifest_entry e = {};
	char data[PATH_MAX];
	struct stat st;
	ssize_t len = 0;
	int ret;

	if (fstatat(dfd, name, &st, AT_SYMLINK_NOFOLLOW)) {
		pr_perror("Can't stat %s", path);
		return -1;
	}
	if (st.st_dev != m->dev || ++m->entries > MANIFEST_MAX_ENTRIES)
		return 1;
	/* hard links and sockets are rare enough to leave to tar */
	if ((!S_ISDIR(st.st_mode) && st.st_nlink > 1) || S_ISSOCK(st.st_mode))
		return 1;

	if (!S_ISLNK(st.st_mode)) {
		ret = has_kept_xattrs(dfd, name);
		if (ret)
			return ret;
	}

	if (S_ISLNK(st.st_mode)) {
		len = readlinkat(dfd, name, data, sizeof(data) - 1);
		if (len < 0 || len >= sizeof(data) - 1) {
			pr_perror("Can't read link %s", path);
			return -1;
		}
		data[len++] = '\0';
	} else if (S_ISREG(st.st_mode)) {
		m->data += st.st_size;
		if (m->data > MANIFEST_MAX_DATA)
			return 1;
		len = st.st_size;
	}

	e.mode = st.st_mode;
	e.uid = st.st_uid;
	e.gid = st.st_gid;
	e.rdev = st.st_rdev;
	e.mtime_sec = st.st_mtim.tv_sec;
	e.mtime_nsec = st.st_mtim.tv_nsec;
	e.path_len = strlen(path) + 1;
	e.data_len = len;

	if (manifest_add(m, &e, sizeof(e)) || manifest_add(m, path, e.path_len))
		return -1;

	if (S_ISLNK(st.st_mode))
		return manifest_add(m, data, len);

	if (S_ISREG(st.st_mode) && len) {
		char *content;
		int fd;

		content = xmalloc(len);
		if (!content)
			return -1;
		fd = openat(dfd, name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
		ret = -1;
		if (fd < 0 || read_all(fd, content, len) != len)
			pr_perror("Can't read %s", path);
		else
			ret = manifest_add(m, content, len);
		close_safe(&fd);
		xfree(content);
		return ret;
	}

	return 0;
}

static int collect_dir(struct manifest *m, int dfd, const char *prefix)
{
	struct dirent *de;
	int fd, ret = 0;
	DIR *dir;

	fd = openat(dfd, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (fd < 0) {
		pr_perror("Can't open directory %s", prefix);
		return -1;
	}
	dir = fdopendir(fd);
	if (!dir) {
		pr_perror("Can't read directory %s", prefix);
		close(fd);
		return -1;
	}

	while (!ret) {
		char path[PATH_MAX];
		struct stat st;

		errno = 0;
		de = readdir(dir);
		if (!de) {
			if (errno) {
				pr_perror("Can't read directory %s", prefix);
				ret = -1;
			}
			break;
		}
		if (dir_dots(de))
			continue;
		if (snprintf(path, sizeof(path), "%s%s%s", prefix, *prefix ? "/" : "", de->d_name) >= sizeof(path)) {
			ret = 1;
			break;
		}

		ret = collect_entry(m, dirfd(dir), de->d_name, path);
		if (ret)
			break;

		if (fstatat(dirfd(dir), de->d_name, &st, AT_SYMLINK_NOFOLLOW)) {
			pr_perror("Can't stat %s", path);
			ret = -1;
		} else if (S_ISDIR(st.st_mode)) {
			int sub = openat(dirfd(dir), de->d_name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);

			if (sub < 0) {
				pr_perror("Can't open directory %s", path);
				ret = -1;
			} else {
				ret = collect_dir(m, sub, path);
				close(sub);
			}
		}
	}

	closedir(dir);
	return ret;
}

/*
 * Write the content of the directory @dfd to @img_fd as a manifest. Returns 0
 * when done, 1 when the content needs tar (nothing is written then) and -1 on
 * error.
 */
int tmpfs_manifest_dump(int dfd, int img_fd)
{
	struct manifest m = {};
	struct stat st;
	int ret = -1;

	if (fstat(dfd, &st)) {
		pr_perror("Can't stat tmpfs root");
		return -1;
	}
	m.dev = st.st_dev;

	if (manifest_add(&m, MANIFEST_MAGIC, MANIFEST_MAGIC_LEN))
		goto out;
	ret = collect_entry(&m, dfd, ".", ".");
	if (!ret)
		ret = collect_dir(&m, dfd, "");
	if (!ret && write_all(img_fd, m.buf, m.len) != m.len) {
		pr_perror("Can't write tmpfs manifest");
		ret = -1;
	}
out:
	xfree(m.buf);
	return ret;
}

static bool path_is_inside(const char *path)
{
	const char *p = path;

	if (*p == '/' || !*p)
		return false;
	while (p) {
		if (p[0] == '.' && p[1] == '.' && (p[2] == '/' || !p[2]))
			return false;
		p = strchr(p, '/');
		if (p)
			p++;
	}
	return true;
}

static int create_entry(int dfd, const struct manifest_entry *e, const char *path, const char *data)
{
	struct timespec times[2] = { { .tv_nsec = UTIME_OMIT }, { e->mtime_sec, e->mtime_nsec } };
	mode_t perm = e->mode & 07777;
	int ret = 0, fd;

	if (!strcmp(path, ".")) {
		/* the mount point itself exists already */
	} else if (S_ISDIR(e->mode)) {
		ret = mkdirat(dfd, path, 0700);
		if (ret && errno == EEXIST)
			ret = 0;
	} else {
		if (unlinkat(dfd, path, 0) && errno != ENOENT) {
			pr_perror("Can't replace %s", path);
			return -1;
		}
		if (S_ISLNK(e->mode)) {
			ret = symlinkat(data, dfd, path);
		} else if (S_ISREG(e->mode)) {
			fd = openat(dfd, path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
			if (fd < 0 || write_all(fd, data, e->data_len) != e->data_len)
				ret = -1;
			close_safe(&fd);
		} else {
			ret = mknodat(dfd, path, (e->mode & S_IFMT) | 0600, e->rdev);
		}
	}
	if (ret) {
		pr_perror("Can't create %s", path);
		return -1;
	}

	/* the owner first, changing it clears the set-id bits */
	if (fchownat(dfd, path, e->uid, e->gid, AT_SYMLINK_NOFOLLOW) ||
	    (!S_ISLNK(e->mode) && fchmodat(dfd, path, perm, 0))) {
		pr_perror("Can't set the owner or mode of %s", path);
		return -1;
	}
	/* directories get their time once their content is in place */
	if (!S_ISDIR(e->mode) && utimensat(dfd, path, times, AT_SYMLINK_NOFOLLOW)) {
		pr_perror("Can't set the time of %s", path);
		return -1;
	}
	return 0;
}

static int apply_manifest(int dfd, const char *buf, size_t len, bool dir_times)
{
	size_t off = MANIFEST_MAGIC_LEN;

	while (off < len) {
		struct manifest_entry e;
		const char *path, *data;

		if (len - off < sizeof(e))
			goto bad;
		memcpy(&e, buf + off, sizeof(e));
		off += sizeof(e);
		if (!e.path_len || e.path_len > len - off || e.data_len > len - off - e.path_len)
			goto bad;
		path = buf + off;
		data = path + e.path_len;
		off += e.path_len + e.data_len;
		if (path[e.path_len - 1] || !path_is_inside(path))
			goto bad;
		if (S_ISLNK(e.mode) && (!e.data_len || data[e.data_len - 1]))
			goto bad;

		if (!dir_times) {
			if (create_entry(dfd, &e, path, data))
				return -1;
		} else if (S_ISDIR(e.mode)) {
			struct timespec times[2] = { { .tv_nsec = UTIME_OMIT }, { e.mtime_sec, e.mtime_nsec } };

			if (utimensat(dfd, path, times, AT_SYMLINK_NOFOLLOW)) {
				pr_perror("Can't set the time of %s", path);
				return -1;
			}
		}
	}
	return 0;
bad:
	pr_err("Broken tmpfs manifest\n");
	return -1;
}

/*
 * Restore a manifest from @img_fd into the directory @target. Returns 0 when
 * done, 1 when the image is not a manifest (the file position is unchanged)
 * and -1 on error.
 */
int tmpfs_manifest_restore(int img_fd, const char *target)
{
	char magic[MANIFEST_MAGIC_LEN], *buf = NULL;
	int dfd = -1, ret = -1;
	struct stat st;

	if (pread(img_fd, magic, sizeof(magic), 0) != sizeof(magic) || memcmp(magic, MANIFEST_MAGIC, sizeof(magic)))
		return 1;

	if (fstat(img_fd, &st)) {
		pr_perror("Can't stat tmpfs manifest");
		return -1;
	}
	if (st.st_size > 4 * MANIFEST_MAX_DATA + MANIFEST_MAX_ENTRIES * (sizeof(struct manifest_entry) + PATH_MAX)) {
		pr_err("Tmpfs manifest is too big\n");
		return -1;
	}
	buf = xmalloc(st.st_size);
	if (!buf)
		return -1;
	if (pread(img_fd, buf, st.st_size, 0) != st.st_size) {
		pr_perror("Can't read tmpfs manifest");
		goto out;
	}

	dfd = open(target, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (dfd < 0) {
		pr_perror("Can't open %s", target);
		goto out;
	}

	if (!apply_manifest(dfd, buf, st.st_size, false))
		ret = apply_manifest(dfd, buf, st.st_size, true);
out:
	close_safe(&dfd);
	xfree(buf);
	return ret;
}
