package shell

import (
	"fmt"
	"path"
	"strings"
)

// mnt is one line of /proc/mounts.
type mnt struct{ src, target, fs, opts string }

// cisTmp is the size the hardening gives the /tmp tmpfs (CIS 1.1.2: a separate /tmp, nodev, nosuid, noexec).
const cisTmp = 2097152

// mounts is the mount table in mount order: what the kernel and systemd mount at boot (an Azure
// kernel boots without an initramfs, so its root comes first), the snaps, the disks, and with the
// persona's hardening /tmp, /var/tmp and /dev/shm without exec.
func (h *Host) mounts() []mnt {
	run := int64(0)
	var later []mnt // what df lists after /run/lock, in df's (the mount table's) order
	for _, r := range h.dfRows() {
		switch {
		case r.mount == "/run":
			run = r.size
		case strings.HasPrefix(r.mount, "/snap/"):
			o := "ro,nodev,relatime,errors=continue"
			if strings.HasPrefix(h.Kernel, "6.") {
				o += ",threads=single"
			}
			later = append(later, mnt{r.src, r.mount, "squashfs", o})
		case r.mount == "/boot/efi":
			later = append(later, mnt{r.src, r.mount, "vfat", "rw,relatime,fmask=0077,dmask=0077,codepage=437,iocharset=iso8859-1,shortname=mixed,errors=remount-ro"})
		case r.mount == "/boot" || r.mount == "/mnt":
			later = append(later, mnt{r.src, r.mount, "ext4", "rw,relatime"})
		case r.mount == "/tmp": // fstab's, and /var/tmp bound onto it (df leaves the bind out)
			later = append(later, mnt{"tmpfs", "/tmp", "tmpfs", fmt.Sprintf("rw,nosuid,nodev,noexec,relatime,size=%dk,inode64", cisTmp)},
				mnt{"tmpfs", "/var/tmp", "tmpfs", fmt.Sprintf("rw,nosuid,nodev,noexec,relatime,size=%dk,inode64", cisTmp)})
		}
	}
	total := h.mem().total
	shmOpts := "rw,nosuid,nodev,inode64"
	if h.NoexecTmp {
		shmOpts = "rw,nosuid,nodev,noexec,relatime,inode64"
	}
	tmpfs := func(target, extra string) mnt {
		return mnt{"tmpfs", target, "tmpfs", "rw,nosuid,nodev,noexec,relatime" + extra + ",inode64"}
	}
	early := []mnt{{"sysfs", "/sys", "sysfs", "rw,nosuid,nodev,noexec,relatime"}, {"proc", "/proc", "proc", "rw,nosuid,nodev,noexec,relatime"}}
	dev := mnt{"udev", "/dev", "devtmpfs", fmt.Sprintf("rw,nosuid,relatime,size=%dk,nr_inodes=%d,mode=755,inode64", total/2&^3, total/8)}
	pts := mnt{"devpts", "/dev/pts", "devpts", "rw,nosuid,noexec,relatime,gid=5,mode=620,ptmxmode=000"}
	runM := tmpfs("/run", fmt.Sprintf(",size=%dk,mode=755", run))
	var out []mnt
	if h.azure() {
		dev.src = "devtmpfs"
		out = append(out, mnt{"/dev/root", "/", "ext4", "rw,relatime,discard,errors=remount-ro"}, dev)
		out = append(out, early...)
		out = append(out, mnt{"securityfs", "/sys/kernel/security", "securityfs", "rw,nosuid,nodev,noexec,relatime"},
			mnt{"tmpfs", "/dev/shm", "tmpfs", shmOpts}, pts, runM)
	} else {
		out = append(out, early...)
		out = append(out, dev, pts, runM, mnt{"/dev/mapper/ubuntu--vg-ubuntu--lv", "/", "ext4", "rw,relatime"},
			mnt{"securityfs", "/sys/kernel/security", "securityfs", "rw,nosuid,nodev,noexec,relatime"}, mnt{"tmpfs", "/dev/shm", "tmpfs", shmOpts})
	}
	out = append(out, tmpfs("/run/lock", ",size=5120k"),
		mnt{"cgroup2", "/sys/fs/cgroup", "cgroup2", "rw,nosuid,nodev,noexec,relatime,nsdelegate,memory_recursiveprot"},
		mnt{"pstore", "/sys/fs/pstore", "pstore", "rw,nosuid,nodev,noexec,relatime"})
	if h.azure() { // a generation 2 VM boots by UEFI
		out = append(out, mnt{"efivarfs", "/sys/firmware/efi/efivars", "efivarfs", "rw,nosuid,nodev,noexec,relatime"})
	}
	out = append(out, mnt{"bpf", "/sys/fs/bpf", "bpf", "rw,nosuid,nodev,noexec,relatime,mode=700"},
		mnt{"systemd-1", "/proc/sys/fs/binfmt_misc", "autofs", fmt.Sprintf("rw,relatime,fd=29,pgrp=1,timeout=0,minproto=5,maxproto=5,direct,pipe_ino=%d", 15000+h.hash("binfmt")%900)},
		mnt{"hugetlbfs", "/dev/hugepages", "hugetlbfs", "rw,relatime,pagesize=2M"}, mnt{"mqueue", "/dev/mqueue", "mqueue", "rw,nosuid,nodev,noexec,relatime"},
		mnt{"debugfs", "/sys/kernel/debug", "debugfs", "rw,nosuid,nodev,noexec,relatime"}, mnt{"tracefs", "/sys/kernel/tracing", "tracefs", "rw,nosuid,nodev,noexec,relatime"},
		mnt{"fusectl", "/sys/fs/fuse/connections", "fusectl", "rw,nosuid,nodev,noexec,relatime"}, mnt{"configfs", "/sys/kernel/config", "configfs", "rw,nosuid,nodev,noexec,relatime"})
	out = append(out, later...)
	out = append(out, mnt{"binfmt_misc", "/proc/sys/fs/binfmt_misc", "binfmt_misc", "rw,nosuid,nodev,noexec,relatime"})
	for _, r := range h.userRun(total) {
		u := h.user(h.User)
		out = append(out, mnt{"tmpfs", r.mount, "tmpfs", fmt.Sprintf("rw,nosuid,nodev,relatime,size=%dk,nr_inodes=%d,mode=700,uid=%d,gid=%d,inode64", r.size, r.size/4, u.UID, u.GID)})
	}
	return out
}

func (h *Host) procMounts() string {
	var b strings.Builder
	for _, m := range h.mounts() {
		fmt.Fprintf(&b, "%s %s %s %s 0 0\n", m.src, m.target, m.fs, m.opts)
	}
	return b.String()
}

// fstab is the image's /etc/fstab, with the hardening's lines when the persona has it.
func (h *Host) fstab() string {
	var b strings.Builder
	if h.azure() {
		b.WriteString("LABEL=cloudimg-rootfs\t/\t ext4\tdiscard,errors=remount-ro\t0 1\nLABEL=UEFI\t/boot/efi\tvfat\tumask=0077\t0 1\n")
		b.WriteString("/dev/disk/cloud/azure_resource-part1\t/mnt\tauto\tdefaults,nofail,x-systemd.after=cloud-init.service,_netdev,comment=cloudconfig\t0\t2\n")
	} else {
		fmt.Fprintf(&b, "# /etc/fstab: static file system information.\n#\n# Use 'blkid' to print the universally unique identifier for a\n# device; this may be used with UUID= as a more robust way to name devices\n# that works even if disks are added and removed. See fstab(5).\n#\n# <file system> <mount point>   <type>  <options>       <dump>  <pass>\n# / was on /dev/ubuntu-vg/ubuntu-lv during curtin installation\n/dev/disk/by-id/dm-uuid-LVM-%s / ext4 defaults 0 1\n# /boot was on /dev/sda2 during curtin installation\n/dev/disk/by-uuid/%s /boot ext4 defaults 0 1\n/swap.img\tnone\tswap\tsw\t0\t0\n",
			h.uuidish("lvm", 64), h.uuid("boot"))
	}
	if h.NoexecTmp {
		b.WriteString("# CIS 1.1.2-1.1.8: /tmp, /var/tmp and /dev/shm are nodev,nosuid,noexec\n")
		fmt.Fprintf(&b, "tmpfs\t/tmp\ttmpfs\tdefaults,rw,nosuid,nodev,noexec,relatime,size=2G\t0 0\n/tmp\t/var/tmp\tnone\tbind\t0 0\ntmpfs\t/dev/shm\ttmpfs\tdefaults,rw,nosuid,nodev,noexec,relatime\t0 0\n")
	}
	return b.String()
}

func (h *Host) uuid(k string) string {
	x, y := h.hash("uuid"+k), h.hash("uuid#"+k)
	return fmt.Sprintf("%08x-%04x-4%03x-%04x-%012x", uint32(x), uint16(x>>32), uint16(x>>48)&0xfff, uint16(y)&0x3fff|0x8000, y>>16)
}

func (h *Host) uuidish(k string, n int) string {
	const a = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	b := make([]byte, n)
	for i := range b {
		b[i] = a[h.hash(fmt.Sprint(k, i))%uint64(len(a))]
	}
	return string(b)
}

// mountOf is the mount p is on: the longest target that is p or above it.
func (h *Host) mountOf(p string) mnt {
	var best mnt
	for _, m := range h.mounts() {
		if (p == m.target || strings.HasPrefix(p, strings.TrimSuffix(m.target, "/")+"/")) && len(m.target) >= len(best.target) {
			best = m
		}
	}
	return best
}

// tmpfs reports whether p is on a tmpfs the persona's hardening (or the image) mounts: its
// directories have tmpfs sizes and no blocks.
func (h *Host) tmpfs(p string) bool {
	return p == "/dev/shm" || strings.HasPrefix(p, "/dev/shm/") || h.NoexecTmp && (p == "/tmp" || strings.HasPrefix(p, "/tmp/"))
}

// tmpUsed is what the session's files take on the /tmp tmpfs, in KiB, as df counts pages.
func (h *Host) tmpUsed() int64 {
	var n int64
	for p, d := range h.Files {
		if strings.HasPrefix(p, "/tmp/") {
			n += (int64(len(d)) + 4095) / 4096 * 4
		}
	}
	return n
}

// noexec reports whether p is on a filesystem mounted without exec: execve fails with EACCES and
// the loader cannot map it.
func (h *Host) noexec(p string) bool {
	return strings.Contains(","+h.mountOf(p).opts+",", ",noexec,")
}

// cmdMount lists the mount table (util-linux 2.37); mounting is root's.
func cmdMount(c *call) int {
	if len(c.args) > 1 && c.args[1] != "-l" {
		if c.args[1] == "-t" && len(c.args) == 3 {
			for _, m := range c.h.mounts() {
				if m.fs == c.args[2] {
					fmt.Fprintf(&c.out, "%s on %s type %s (%s)\n", m.src, m.target, m.fs, m.opts)
				}
			}
			return 0
		}
		if c.h.User != "root" && !strings.HasPrefix(c.args[1], "-") {
			c.err.WriteString("mount: only root can do that\n")
			return 1
		}
		return uncov
	}
	for _, m := range c.h.mounts() {
		fmt.Fprintf(&c.out, "%s on %s type %s (%s)\n", m.src, m.target, m.fs, m.opts)
	}
	return 0
}

// cmdFindmnt prints the mount tree, or the mount of one target (util-linux 2.37's layout: each
// column as wide as its widest cell, one space apart, the last not padded).
func cmdFindmnt(c *call) int {
	list, noHead, target := false, false, ""
	for _, a := range c.args[1:] {
		switch {
		case a == "-l" || a == "--list":
			list = true
		case a == "-n" || a == "--noheadings":
			noHead = true
		case a == "-ln" || a == "-nl":
			list, noHead = true, true
		case strings.HasPrefix(a, "-"):
			return uncov
		case target == "":
			target = a
		default:
			return uncov
		}
	}
	ms := c.h.mounts()
	src := func(m mnt) string {
		if m.src == "/dev/root" {
			return "/dev/sda1" // findmnt resolves the kernel's name
		}
		return m.src
	}
	rows := [][]string{{"TARGET", "SOURCE", "FSTYPE", "OPTIONS"}}
	if noHead {
		rows = nil
	}
	if target != "" {
		p := c.path(target)
		found := false
		for _, m := range ms {
			if m.target == path.Clean(p) {
				rows, found = append(rows, []string{m.target, src(m), m.fs, m.opts}), true
			}
		}
		if !found {
			return 1
		}
	} else {
		// the tree: each mount under the nearest mount above it, in mount order
		parent := func(t string) string {
			best := ""
			for _, m := range ms {
				if m.target != t && (m.target == "/" || strings.HasPrefix(t, m.target+"/")) && len(m.target) > len(best) {
					best = m.target
				}
			}
			return best
		}
		var walk func(t, pre string)
		walk = func(t, pre string) {
			var kids []mnt
			for _, m := range ms {
				if m.target != "/" && parent(m.target) == t && !(m.fs == "binfmt_misc" && t == "/proc/sys/fs/binfmt_misc") {
					kids = append(kids, m)
				}
			}
			for i, m := range kids {
				branch, next := "├─", "│ "
				if i == len(kids)-1 {
					branch, next = "└─", "  "
				}
				name := pre + branch + m.target
				if list {
					name = m.target
				}
				rows = append(rows, []string{name, src(m), m.fs, m.opts})
				if m.target == "/proc/sys/fs/binfmt_misc" { // the automount point and what it mounted
					for _, b := range ms {
						if b.fs == "binfmt_misc" {
							n := pre + next + "└─" + b.target
							if list {
								n = b.target
							}
							rows = append(rows, []string{n, src(b), b.fs, b.opts})
						}
					}
				}
				walk(m.target, pre+next)
			}
		}
		for _, m := range ms {
			if m.target == "/" {
				rows = append(rows, []string{"/", src(m), m.fs, m.opts})
			}
		}
		walk("/", "")
	}
	w := make([]int, 3)
	for _, r := range rows {
		for i := range w {
			w[i] = max(w[i], len([]rune(r[i])))
		}
	}
	for _, r := range rows {
		for i := range w {
			c.out.WriteString(r[i] + strings.Repeat(" ", w[i]-len([]rune(r[i]))+1))
		}
		c.out.WriteString(r[3] + "\n")
	}
	return 0
}
