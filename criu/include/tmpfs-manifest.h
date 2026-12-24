#ifndef __CR_TMPFS_MANIFEST_H__
#define __CR_TMPFS_MANIFEST_H__

extern int tmpfs_manifest_dump(int dfd, int img_fd);
extern int tmpfs_manifest_restore(int img_fd, const char *target);

#endif
