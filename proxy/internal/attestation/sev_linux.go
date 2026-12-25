//go:build linux

package attestation

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"runtime"
	"syscall"
	"unsafe"
)

const (
	sevGuestDevice = "/dev/sev-guest"
	// _IOWR('S', 0x02, struct snp_guest_request_ioctl) where sizeof == 32.
	snpGetExtReportIOC    = 0xc0205302
	snpReportRespOffset   = 32
	snpReportRespStatusOK = 0
)

type snpReportReq struct {
	UserData [UserDataSize]byte
	VMPL     uint32
	Reserved [28]byte
}

type snpExtReportReq struct {
	Data         snpReportReq
	CertsAddress uint64
	CertsLen     uint32
	_            uint32
}

type snpReportResp struct {
	Data [4000]byte
}

type snpGuestRequestIoctl struct {
	MsgVersion uint8
	_          [7]byte
	ReqData    uint64
	RespData   uint64
	ExitInfo2  uint64
}

// Compile-time checks against /usr/include/linux/sev-guest.h on x86_64/arm64 Linux.
var (
	_ [96]byte   = [unsafe.Sizeof(snpReportReq{})]byte{}
	_ [112]byte  = [unsafe.Sizeof(snpExtReportReq{})]byte{}
	_ [4000]byte = [unsafe.Sizeof(snpReportResp{})]byte{}
	_ [32]byte   = [unsafe.Sizeof(snpGuestRequestIoctl{})]byte{}
)

type linuxReporter struct{}

// DefaultReporter returns the Linux /dev/sev-guest ioctl reporter.
func DefaultReporter() Reporter { return linuxReporter{} }

func (linuxReporter) GetExtReport(userData [UserDataSize]byte) (RawEvidence, error) {
	f, err := os.OpenFile(sevGuestDevice, os.O_RDONLY|syscall.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ENODEV) {
			return RawEvidence{}, ErrUnavailable
		}
		return RawEvidence{}, fmt.Errorf("%w: open %s: %v", ErrUnavailable, sevGuestDevice, err)
	}
	defer f.Close()

	certs := make([]byte, MaxCertsSize)
	extReq := snpExtReportReq{
		Data: snpReportReq{
			UserData: userData,
			VMPL:     0,
		},
		CertsAddress: uint64(uintptr(unsafe.Pointer(&certs[0]))),
		CertsLen:     uint32(len(certs)),
	}
	var resp snpReportResp
	ioc := snpGuestRequestIoctl{
		MsgVersion: 1,
		ReqData:    uint64(uintptr(unsafe.Pointer(&extReq))),
		RespData:   uint64(uintptr(unsafe.Pointer(&resp))),
	}

	_, _, errno := syscall.Syscall(
		syscall.SYS_IOCTL,
		f.Fd(),
		snpGetExtReportIOC,
		uintptr(unsafe.Pointer(&ioc)),
	)
	runtime.KeepAlive(certs)
	runtime.KeepAlive(&extReq)
	runtime.KeepAlive(&resp)
	runtime.KeepAlive(&ioc)
	if errno != 0 {
		return RawEvidence{}, fmt.Errorf("%w: SNP_GET_EXT_REPORT errno=%d exitinfo2=0x%x", ErrUnavailable, errno, ioc.ExitInfo2)
	}
	status := binary.LittleEndian.Uint32(resp.Data[0:4])
	reportSize := binary.LittleEndian.Uint32(resp.Data[4:8])
	if status != snpReportRespStatusOK {
		return RawEvidence{}, fmt.Errorf("%w: SNP report status=%d", ErrUnavailable, status)
	}
	if reportSize != ReportSize || snpReportRespOffset+int(reportSize) > len(resp.Data) {
		return RawEvidence{}, fmt.Errorf("%w: unexpected SNP report size=%d", ErrUnavailable, reportSize)
	}
	if extReq.CertsLen > MaxCertsSize {
		return RawEvidence{}, fmt.Errorf("%w: unexpected certificate length=%d", ErrUnavailable, extReq.CertsLen)
	}
	return RawEvidence{
		Report: bytes.Clone(resp.Data[snpReportRespOffset : snpReportRespOffset+ReportSize]),
		Certs:  bytes.Clone(certs[:extReq.CertsLen]),
	}, nil
}
