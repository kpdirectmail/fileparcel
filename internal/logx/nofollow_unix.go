//go:build unix

package logx

import "syscall"

const noFollow = syscall.O_NOFOLLOW
