// Package platform reads Linux system state without changing it.
package platform

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"

	"golang.org/x/sys/unix"
)

// ErrNotRegular means a path that should be a file is something else.
var ErrNotRegular = errors.New("not a regular file")

// Stat is the metadata Instra records.
type Stat struct {
	Type         string
	Mode         uint32
	UID, GID     uint32
	Size         int64
	Mtime, Ctime int64
	Dev, Ino     uint64
}

func convert(s *unix.Stat_t) Stat {
	t := map[uint32]string{unix.S_IFREG: "file", unix.S_IFDIR: "directory", unix.S_IFLNK: "symlink", unix.S_IFIFO: "fifo",
		unix.S_IFSOCK: "socket", unix.S_IFCHR: "character device", unix.S_IFBLK: "block device"}[s.Mode&unix.S_IFMT]
	return Stat{Type: t, Mode: s.Mode & 0o7777, UID: s.Uid, GID: s.Gid, Size: s.Size, Mtime: s.Mtim.Nano(), Ctime: s.Ctim.Nano(), Dev: uint64(s.Dev), Ino: s.Ino} //nolint:unconvert
}

func retry(f func() error) error {
	for {
		if err := f(); err != unix.EINTR {
			return err
		}
	}
}

func openat(dir int, name string, flags int) (int, error) {
	fd := -1
	err := retry(func() (e error) {
		fd, e = unix.Openat(dir, name, flags|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
		return
	})
	if err != nil {
		return -1, &fs.PathError{Op: "open", Path: name, Err: err}
	}
	return fd, nil
}

// OpenDir opens an absolute directory one component at a time and refuses to
// pass through any symbolic link.
func OpenDir(path string) (*os.File, error) {
	if !strings.HasPrefix(path, "/") {
		return nil, fmt.Errorf("path is not absolute: %q", path)
	}
	fd, err := openat(unix.AT_FDCWD, "/", unix.O_RDONLY|unix.O_DIRECTORY)
	if err != nil {
		return nil, err
	}
	for part := range strings.SplitSeq(path, "/") {
		if part == "" {
			continue
		}
		next, err := openDirAt(fd, part)
		unix.Close(fd)
		if err != nil {
			return nil, err
		}
		fd = next
	}
	return os.NewFile(uintptr(fd), path), nil
}

// ErrSymlink means a path component is a symbolic link.
var ErrSymlink = errors.New("a path component is a symbolic link")

func openDirAt(dir int, name string) (int, error) {
	fd, err := openat(dir, name, unix.O_RDONLY|unix.O_DIRECTORY)
	if errors.Is(err, unix.ENOTDIR) || errors.Is(err, unix.ELOOP) {
		var st unix.Stat_t
		if e := unix.Fstatat(dir, name, &st, unix.AT_SYMLINK_NOFOLLOW); e == nil && st.Mode&unix.S_IFMT == unix.S_IFLNK {
			return -1, ErrSymlink
		}
	}
	if errors.Is(err, unix.EACCES) {
		// Directories that can be entered but not listed still allow targets.
		if p, e := openat(dir, name, unix.O_PATH|unix.O_DIRECTORY); e == nil {
			return p, nil
		}
	}
	return fd, err
}

// OpenDirAt opens a subdirectory without following links.
func OpenDirAt(dir *os.File, name string) (*os.File, error) {
	fd, err := openDirAt(int(dir.Fd()), name)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), name), nil
}

// OpenFileAt opens a regular file without following links or blocking.
func OpenFileAt(dir *os.File, name string) (*os.File, Stat, error) {
	fd, err := openat(int(dir.Fd()), name, unix.O_RDONLY|unix.O_NOATIME)
	if errors.Is(err, unix.EPERM) { // O_NOATIME is limited to the file's owner
		fd, err = openat(int(dir.Fd()), name, unix.O_RDONLY)
	}
	if err != nil {
		return nil, Stat{}, err
	}
	f := os.NewFile(uintptr(fd), name)
	st, err := StatFile(f)
	if err == nil && st.Type != "file" {
		err = ErrNotRegular
	}
	if err != nil {
		f.Close()
		return nil, Stat{}, err
	}
	return f, st, nil
}

// StatFile describes an open file.
func StatFile(f *os.File) (Stat, error) {
	var s unix.Stat_t
	if err := retry(func() error { return unix.Fstat(int(f.Fd()), &s) }); err != nil {
		return Stat{}, &fs.PathError{Op: "stat", Path: f.Name(), Err: err}
	}
	return convert(&s), nil
}

// StatAt describes a directory entry without following links.
func StatAt(dir *os.File, name string) (Stat, error) {
	var s unix.Stat_t
	if err := retry(func() error { return unix.Fstatat(int(dir.Fd()), name, &s, unix.AT_SYMLINK_NOFOLLOW) }); err != nil {
		return Stat{}, &fs.PathError{Op: "stat", Path: name, Err: err}
	}
	return convert(&s), nil
}

// ReadlinkAt reads a symbolic link's target.
func ReadlinkAt(dir *os.File, name string) (string, error) {
	buf := make([]byte, unix.PathMax)
	n, err := unix.Readlinkat(int(dir.Fd()), name, buf)
	if err != nil {
		return "", &fs.PathError{Op: "readlink", Path: name, Err: err}
	}
	return string(buf[:n]), nil
}

// FS identifies a mounted filesystem.
type FS struct {
	Type, ID string
	Refused  bool // virtual, network or user-space filesystem
}

var fsTypes = map[int64]FS{
	0x9fa0: {"proc", "", true}, 0x62656572: {"sysfs", "", true}, 0x27e0eb: {"cgroup", "", true}, 0x63677270: {"cgroup2", "", true},
	0x64626720: {"debugfs", "", true}, 0x74726163: {"tracefs", "", true}, 0x1cd1: {"devpts", "", true}, 0x73636673: {"securityfs", "", true},
	0xcafe4a11: {"bpf", "", true}, 0x6165676c: {"pstore", "", true}, 0xde5e81e4: {"efivarfs", "", true}, 0x62656570: {"configfs", "", true},
	0x19800202: {"mqueue", "", true}, 0x958458f6: {"hugetlbfs", "", true}, 0x42494e4d: {"binfmt_misc", "", true}, 0x187: {"autofs", "", true},
	0x65735546: {"fuse", "", true}, 0x6969: {"nfs", "", true}, 0xff534d42: {"cifs", "", true}, 0xfe534d42: {"smb2", "", true},
	0x01021997: {"9p", "", true}, 0x00c36400: {"ceph", "", true}, 0x5346414f: {"afs", "", true}, 0x6e736673: {"nsfs", "", true},
	0xef53: {"ext", "", false}, 0x9123683e: {"btrfs", "", false}, 0x58465342: {"xfs", "", false}, 0x01021994: {"tmpfs", "", false},
	0x794c7630: {"overlay", "", false}, 0x2fc12fc1: {"zfs", "", false}, 0xf2f52010: {"f2fs", "", false}, 0x4d44: {"vfat", "", false},
	0x73717368: {"squashfs", "", false}, 0xca451a4e: {"bcachefs", "", false},
}

// Filesystem identifies the filesystem holding an open directory.
func Filesystem(d *os.File) (FS, error) {
	var s unix.Statfs_t
	if err := retry(func() error { return unix.Fstatfs(int(d.Fd()), &s) }); err != nil {
		return FS{}, err
	}
	magic := int64(uint32(s.Type)) //nolint:unconvert
	f, ok := fsTypes[magic]
	if !ok {
		f.Type = fmt.Sprintf("0x%x", magic)
	}
	f.ID = fmt.Sprintf("%08x%08x", uint32(s.Fsid.Val[0]), uint32(s.Fsid.Val[1]))
	return f, nil
}

// Reason reduces an error to a stable word for coverage records.
func Reason(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, ErrSymlink), errors.Is(err, unix.ELOOP):
		return "symlink"
	case errors.Is(err, fs.ErrNotExist):
		return "missing"
	case errors.Is(err, fs.ErrPermission), errors.Is(err, unix.EBADF): // EBADF: listing an O_PATH directory
		return "denied"
	case errors.Is(err, ErrNotRegular):
		return "special"
	case errors.Is(err, unix.ENOTDIR):
		return "not_directory"
	}
	return "error"
}
