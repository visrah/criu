/*
 * In-process dump and restore of tiny tmpfs mounts.
 *
 * A container has a few tmpfs mounts (/dev, the masked paths) which hold
 * nothing but directories, device nodes and symlinks. Running tar and gzip for
 * each of them costs several milliseconds on every dump and restore.
 *
 * When the content is small and plain it is written here, as a regular pax
 * archive inside a gzip stream which only uses stored (uncompressed) blocks.
 * The image keeps the format tar expects, so an older criu restores it with
 * tar as before. The gzip comment marks the streams which can be restored in
 * this process; every other image goes to tar.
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

/* Above these limits tar (and its compression) is the better tool. */
#define TMPFS_MAX_DATA	  (64 * 1024)
#define TMPFS_MAX_ENTRIES 512
/* far more than the limits above can produce */
#define TMPFS_MAX_IMAGE (16 * 1024 * 1024)

#define TAR_BLOCK  512
#define TAR_RECORD (20 * TAR_BLOCK)
/* the largest number an eight byte octal header field holds */
#define TAR_MAX_ID 07777777

/* gzip with a comment field, which tells our streams apart */
static const unsigned char gzip_head[] = { 0x1f, 0x8b, 8, 0x10, 0, 0, 0, 0, 0, 3,
					   'c', 'r', 'i', 'u', '-', 't', 'm', 'p', 'f', 's', 0 };
#define STORED_MAX 0xffff

struct tar_header {
	char name[100];
	char mode[8];
	char uid[8];
	char gid[8];
	char size[12];
	char mtime[12];
	char chksum[8];
	char typeflag;
	char linkname[100];
	char magic[8];
	char uname[32];
	char gname[32];
	char devmajor[8];
	char devminor[8];
	char prefix[167];
};

struct manifest {
	char *buf;
	size_t len, size;
	size_t data;
	unsigned int entries;
	dev_t dev;
};

static uint32_t crc32_of(const void *data, size_t len)
{
	const unsigned char *p = data;
	uint32_t crc = ~0U;
	int i;

	while (len--) {
		crc ^= *p++;
		for (i = 0; i < 8; i++)
			crc = (crc >> 1) ^ (0xedb88320 & -(crc & 1));
	}
	return ~crc;
}

static void put_le(unsigned char *p, uint32_t v, int bytes)
{
	while (bytes--) {
		*p++ = v & 0xff;
		v >>= 8;
	}
}

/* Append @len bytes (zeroes if @p is NULL), then pad to a full tar block. */
static int manifest_add(struct manifest *m, const void *p, size_t len)
{
	size_t padded = round_up(len, TAR_BLOCK);

	if (m->len + padded > m->size) {
		size_t size = (m->len + padded) * 2;

		if (xrealloc_safe(&m->buf, size))
			return -1;
		m->size = size;
	}
	memset(m->buf + m->len, 0, padded);
	if (p)
		memcpy(m->buf + m->len, p, len);
	m->len += padded;
	return 0;
}

static int add_header(struct manifest *m, const char *name, const char *link, char type, mode_t mode, uid_t uid,
		      gid_t gid, size_t size, time_t mtime, dev_t rdev)
{
	struct tar_header h = {};
	unsigned int i, sum = 0;

	BUILD_BUG_ON(sizeof(h) != TAR_BLOCK);

	/* too long names are cut here, the pax record before carries them */
	memcpy(h.name, name, strnlen(name, sizeof(h.name)));
	if (link)
		memcpy(h.linkname, link, strnlen(link, sizeof(h.linkname)));
	snprintf(h.mode, sizeof(h.mode), "%07o", mode & 07777);
	snprintf(h.uid, sizeof(h.uid), "%07o", uid);
	snprintf(h.gid, sizeof(h.gid), "%07o", gid);
	snprintf(h.size, sizeof(h.size), "%011zo", size);
	snprintf(h.mtime, sizeof(h.mtime), "%011llo", (unsigned long long)mtime);
	h.typeflag = type;
	memcpy(h.magic, "ustar\00000", sizeof(h.magic));
	if (type == '3' || type == '4') {
		snprintf(h.devmajor, sizeof(h.devmajor), "%07o", major(rdev));
		snprintf(h.devminor, sizeof(h.devminor), "%07o", minor(rdev));
	}

	memset(h.chksum, ' ', sizeof(h.chksum));
	for (i = 0; i < sizeof(h); i++)
		sum += ((unsigned char *)&h)[i];
	snprintf(h.chksum, sizeof(h.chksum), "%06o", sum);

	return manifest_add(m, &h, sizeof(h));
}

/* A pax record is "<length> <key>=<value>\n", the length counting itself. */
static int pax_record(char *buf, size_t size, const char *key, const char *value)
{
	int body = strlen(key) + strlen(value) + 3, len = body, digits;

	do {
		digits = snprintf(NULL, 0, "%d", len);
		len = body + digits;
	} while (snprintf(NULL, 0, "%d", len) != digits);

	if (snprintf(buf, size, "%d %s=%s\n", len, key, value) != len)
		return -1;
	return len;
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
	char link[PATH_MAX], tarname[PATH_MAX + 4], mtime[48], pax[3 * PATH_MAX];
	const char *linkname = NULL;
	char *content = NULL;
	struct stat st;
	size_t len = 0;
	int ret, n, plen;
	ssize_t r;
	char type;

	if (fstatat(dfd, name, &st, AT_SYMLINK_NOFOLLOW)) {
		pr_perror("Can't stat %s", path);
		return -1;
	}
	if (st.st_dev != m->dev || ++m->entries > TMPFS_MAX_ENTRIES)
		return 1;
	/* hard links and sockets are rare enough to leave to tar */
	if ((!S_ISDIR(st.st_mode) && st.st_nlink > 1) || S_ISSOCK(st.st_mode))
		return 1;
	if (st.st_uid > TAR_MAX_ID || st.st_gid > TAR_MAX_ID || st.st_mtim.tv_sec < 0)
		return 1;

	if (!S_ISLNK(st.st_mode)) {
		ret = has_kept_xattrs(dfd, name);
		if (ret)
			return ret;
	}

	if (S_ISDIR(st.st_mode))
		type = '5';
	else if (S_ISREG(st.st_mode))
		type = '0';
	else if (S_ISCHR(st.st_mode))
		type = '3';
	else if (S_ISBLK(st.st_mode))
		type = '4';
	else if (S_ISFIFO(st.st_mode))
		type = '6';
	else if (S_ISLNK(st.st_mode))
		type = '2';
	else
		return 1;

	if (type == '2') {
		r = readlinkat(dfd, name, link, sizeof(link));
		if (r < 0 || r >= sizeof(link)) {
			pr_perror("Can't read link %s", path);
			return -1;
		}
		link[r] = '\0';
		linkname = link;
	} else if (type == '0') {
		/* tar keeps the holes of a sparse file */
		if ((off_t)st.st_blocks * 512 < st.st_size)
			return 1;
		m->data += st.st_size;
		if (m->data > TMPFS_MAX_DATA)
			return 1;
		len = st.st_size;
	}

	/* the names tar gives to the entries of "tar --create ." */
	snprintf(tarname, sizeof(tarname), "./%s%s", strcmp(path, ".") ? path : "",
		 type == '5' && strcmp(path, ".") ? "/" : "");

	if (strlen(tarname) >= PATH_MAX - 1)
		return 1;

	snprintf(mtime, sizeof(mtime), "%lld.%09ld", (long long)st.st_mtim.tv_sec, st.st_mtim.tv_nsec);
	plen = pax_record(pax, sizeof(pax), "mtime", mtime);
	if (plen < 0)
		return -1;
	if (strlen(tarname) > sizeof(((struct tar_header *)0)->name)) {
		n = pax_record(pax + plen, sizeof(pax) - plen, "path", tarname);
		if (n < 0)
			return -1;
		plen += n;
	}
	if (linkname && strlen(linkname) > sizeof(((struct tar_header *)0)->linkname)) {
		n = pax_record(pax + plen, sizeof(pax) - plen, "linkpath", linkname);
		if (n < 0)
			return -1;
		plen += n;
	}
	if (add_header(m, "./PaxHeaders/entry", NULL, 'x', 0644, 0, 0, plen, st.st_mtim.tv_sec, 0) ||
	    manifest_add(m, pax, plen) ||
	    add_header(m, tarname, linkname, type, st.st_mode, st.st_uid, st.st_gid, len, st.st_mtim.tv_sec,
		       st.st_rdev))
		return -1;

	if (len) {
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

/* Write the archive in @m as a gzip stream of stored blocks. */
static int write_stored_gzip(struct manifest *m, int img_fd)
{
	size_t off, out = sizeof(gzip_head);
	unsigned char *gz;
	int ret = -1;

	gz = xmalloc(sizeof(gzip_head) + m->len + 5 * (m->len / STORED_MAX + 1) + 8);
	if (!gz)
		return -1;
	memcpy(gz, gzip_head, sizeof(gzip_head));

	for (off = 0; off < m->len;) {
		size_t n = min_t(size_t, m->len - off, STORED_MAX);

		gz[out++] = off + n == m->len; /* the last block */
		put_le(gz + out, n, 2);
		put_le(gz + out + 2, ~n, 2);
		memcpy(gz + out + 4, m->buf + off, n);
		out += 4 + n;
		off += n;
	}
	put_le(gz + out, crc32_of(m->buf, m->len), 4);
	put_le(gz + out + 4, m->len, 4);
	out += 8;

	if (write_all(img_fd, gz, out) != out)
		pr_perror("Can't write tmpfs image");
	else
		ret = 0;
	xfree(gz);
	return ret;
}

/*
 * Write the content of the directory @dfd to @img_fd. Returns 0 when done, 1
 * when the content needs tar (nothing is written then) and -1 on error.
 */
int tmpfs_manifest_dump(int dfd, int img_fd)
{
	struct manifest m = {};
	struct stat st;
	int ret;

	if (fstat(dfd, &st)) {
		pr_perror("Can't stat tmpfs root");
		return -1;
	}
	m.dev = st.st_dev;

	ret = collect_entry(&m, dfd, ".", ".");
	if (!ret)
		ret = collect_dir(&m, dfd, "");
	/* two empty blocks end the archive, which fills whole records */
	if (!ret) {
		size_t end = m.len + 2 * TAR_BLOCK;

		ret = manifest_add(&m, NULL, (end + TAR_RECORD - 1) / TAR_RECORD * TAR_RECORD - m.len);
	}
	if (!ret)
		ret = write_stored_gzip(&m, img_fd);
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

struct entry {
	char path[PATH_MAX];
	char link[PATH_MAX];
	struct timespec mtime;
	mode_t mode;
	uid_t uid;
	gid_t gid;
	dev_t rdev;
	const char *data;
	size_t size;
};

/*
 * Open the directory which holds @path without following any symlink, so an
 * entry can not lead outside of @dfd. @name is set to the last component.
 */
static int open_parent(int dfd, const char *path, const char **name)
{
	int fd = fcntl(dfd, F_DUPFD_CLOEXEC, 0);
	const char *slash;

	while (fd >= 0 && (slash = strchr(path, '/'))) {
		char dir[NAME_MAX + 1];
		int next = -1;

		if (snprintf(dir, sizeof(dir), "%.*s", (int)(slash - path), path) < sizeof(dir))
			next = openat(fd, dir, O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
		close(fd);
		fd = next;
		path = slash + 1;
	}
	if (fd < 0)
		pr_perror("Can't open the directory of %s", path);
	*name = path;
	return fd;
}

static int create_entry_at(int dfd, const char *path, const struct entry *e)
{
	struct timespec times[2] = { { .tv_nsec = UTIME_OMIT }, e->mtime };
	int ret = 0, fd;

	if (!strcmp(path, ".")) {
		/* the mount point itself exists already */
	} else if (S_ISDIR(e->mode)) {
		ret = mkdirat(dfd, path, 0700);
		if (ret && errno == EEXIST) {
			struct stat st;

			/* fchmodat() below would follow a symlink */
			ret = fstatat(dfd, path, &st, AT_SYMLINK_NOFOLLOW);
			if (!ret && !S_ISDIR(st.st_mode)) {
				errno = ENOTDIR;
				ret = -1;
			}
		}
	} else {
		if (unlinkat(dfd, path, 0) && errno != ENOENT) {
			pr_perror("Can't replace %s", path);
			return -1;
		}
		if (S_ISLNK(e->mode)) {
			ret = symlinkat(e->link, dfd, path);
		} else if (S_ISREG(e->mode)) {
			fd = openat(dfd, path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
			if (fd < 0 || write_all(fd, e->data, e->size) != e->size)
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
	    (!S_ISLNK(e->mode) && fchmodat(dfd, path, e->mode & 07777, 0))) {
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

static int create_entry(int dfd, const struct entry *e)
{
	const char *name;
	int fd, ret;

	fd = open_parent(dfd, e->path, &name);
	if (fd < 0)
		return -1;
	ret = create_entry_at(fd, name, e);
	close(fd);
	return ret;
}

static int set_dir_time(int dfd, const struct entry *e)
{
	struct timespec times[2] = { { .tv_nsec = UTIME_OMIT }, e->mtime };
	const char *name;
	int fd, ret;

	fd = open_parent(dfd, e->path, &name);
	if (fd < 0)
		return -1;
	ret = utimensat(fd, name, times, AT_SYMLINK_NOFOLLOW);
	if (ret)
		pr_perror("Can't set the time of %s", e->path);
	close(fd);
	return ret;
}

static unsigned long long tar_number(const char *field, size_t len)
{
	unsigned long long v = 0;

	while (len-- && *field >= '0' && *field <= '7')
		v = v * 8 + *field++ - '0';
	return v;
}

/* Take what the pax records of one entry override. */
static int parse_pax(const char *p, size_t len, struct entry *e)
{
	const char *end = p + len;

	while (p < end) {
		const char *key, *value, *stop;
		char *space;
		unsigned long n = strtoul(p, &space, 10);

		if (!n || n > end - p || *space != ' ' || p[n - 1] != '\n')
			return -1;
		stop = p + n - 1;
		key = space + 1;
		value = memchr(key, '=', stop - key);
		if (!value)
			return -1;
		value++;
		if (!strncmp(key, "mtime=", 6)) {
			char *dot;

			e->mtime.tv_sec = strtoll(value, &dot, 10);
			e->mtime.tv_nsec = *dot == '.' ? strtol(dot + 1, NULL, 10) : 0;
		} else if (!strncmp(key, "path=", 5)) {
			snprintf(e->path, sizeof(e->path), "%.*s", (int)(stop - value), value);
		} else if (!strncmp(key, "linkpath=", 9)) {
			snprintf(e->link, sizeof(e->link), "%.*s", (int)(stop - value), value);
		}
		p += n;
	}
	return 0;
}

/*
 * One pass over an archive written by tmpfs_manifest_dump(). The first creates
 * the entries, the second sets the times of the directories.
 */
static int apply_archive(int dfd, const char *buf, size_t len, bool dir_times)
{
	struct entry *e;
	bool has_path = false;
	int ret = -1;
	size_t off = 0;

	e = xzalloc(sizeof(*e));
	if (!e)
		return -1;

	while (off + TAR_BLOCK <= len) {
		const struct tar_header *h = (const struct tar_header *)(buf + off);
		size_t size, l;

		if (!h->name[0]) {
			ret = 0;
			goto out;
		}
		off += TAR_BLOCK;
		size = tar_number(h->size, sizeof(h->size));
		if (size > len - off)
			break;

		if (h->typeflag == 'x') {
			e->path[0] = e->link[0] = '\0';
			if (parse_pax(buf + off, size, e))
				break;
			has_path = e->path[0];
			off += round_up(size, TAR_BLOCK);
			continue;
		}

		if (!has_path)
			snprintf(e->path, sizeof(e->path), "%.*s", (int)sizeof(h->name), h->name);
		has_path = false;
		if (!e->link[0])
			snprintf(e->link, sizeof(e->link), "%.*s", (int)sizeof(h->linkname), h->linkname);

		/* "./dir/" -> "dir", "./" -> "." */
		if (strncmp(e->path, "./", 2))
			break;
		memmove(e->path, e->path + 2, strlen(e->path + 2) + 1);
		l = strlen(e->path);
		if (l && e->path[l - 1] == '/')
			e->path[l - 1] = '\0';
		if (!e->path[0])
			strcpy(e->path, ".");
		if (!path_is_inside(e->path))
			break;

		switch (h->typeflag) {
		case '0':
			e->mode = S_IFREG;
			break;
		case '2':
			e->mode = S_IFLNK;
			break;
		case '3':
			e->mode = S_IFCHR;
			break;
		case '4':
			e->mode = S_IFBLK;
			break;
		case '5':
			e->mode = S_IFDIR;
			break;
		case '6':
			e->mode = S_IFIFO;
			break;
		default:
			goto bad;
		}
		e->mode |= tar_number(h->mode, sizeof(h->mode)) & 07777;
		e->uid = tar_number(h->uid, sizeof(h->uid));
		e->gid = tar_number(h->gid, sizeof(h->gid));
		e->rdev = makedev(tar_number(h->devmajor, sizeof(h->devmajor)),
				  tar_number(h->devminor, sizeof(h->devminor)));
		e->data = buf + off;
		e->size = size;
		off += round_up(size, TAR_BLOCK);

		if (!dir_times) {
			if (create_entry(dfd, e))
				goto out;
		} else if (S_ISDIR(e->mode) && set_dir_time(dfd, e)) {
			goto out;
		}
		e->link[0] = '\0';
	}
bad:
	pr_err("Broken tmpfs image\n");
out:
	xfree(e);
	return ret;
}

/* Unpack the stored blocks of @gz into @out, which is big enough. */
static ssize_t read_stored_gzip(const unsigned char *gz, size_t len, char *out)
{
	size_t off = sizeof(gzip_head), n, total = 0;
	unsigned char trailer[8], last;

	do {
		if (len - off < 5)
			return -1;
		last = gz[off];
		n = gz[off + 1] | gz[off + 2] << 8;
		if (last > 1 || (n ^ (gz[off + 3] | gz[off + 4] << 8)) != STORED_MAX || n > len - off - 5)
			return -1;
		memcpy(out + total, gz + off + 5, n);
		total += n;
		off += 5 + n;
	} while (!last);

	if (len - off != sizeof(trailer))
		return -1;
	put_le(trailer, crc32_of(out, total), 4);
	put_le(trailer + 4, total, 4);
	if (memcmp(trailer, gz + off, sizeof(trailer)))
		return -1;
	return total;
}

/*
 * Restore the image on @img_fd into the directory @target. Returns 0 when done,
 * 1 when the image is one for tar (the file position is unchanged) and -1 on
 * error.
 */
int tmpfs_manifest_restore(int img_fd, const char *target)
{
	unsigned char head[sizeof(gzip_head)], *gz = NULL;
	char *buf = NULL;
	int dfd = -1, ret = -1;
	struct stat st;
	ssize_t len;

	if (pread(img_fd, head, sizeof(head), 0) != sizeof(head) || memcmp(head, gzip_head, sizeof(head)))
		return 1;

	if (fstat(img_fd, &st)) {
		pr_perror("Can't stat tmpfs image");
		return -1;
	}
	if (st.st_size > TMPFS_MAX_IMAGE) {
		pr_err("Tmpfs image is too big\n");
		return -1;
	}
	gz = xmalloc(st.st_size);
	buf = xmalloc(st.st_size);
	if (!gz || !buf)
		goto out;
	if (pread(img_fd, gz, st.st_size, 0) != st.st_size) {
		pr_perror("Can't read tmpfs image");
		goto out;
	}
	len = read_stored_gzip(gz, st.st_size, buf);
	if (len < 0) {
		pr_err("Broken tmpfs image\n");
		goto out;
	}

	dfd = open(target, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (dfd < 0) {
		pr_perror("Can't open %s", target);
		goto out;
	}

	if (!apply_archive(dfd, buf, len, false))
		ret = apply_archive(dfd, buf, len, true);
out:
	close_safe(&dfd);
	xfree(buf);
	xfree(gz);
	return ret;
}
