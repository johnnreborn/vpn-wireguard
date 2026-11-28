package sshproxy

// SSH 요청/채널 페이로드 구조체이며, golang.org/x/crypto/ssh 의 SSH-wire 인코딩(RFC
// 4254)으로 마샬링합니다.

type execReq struct {
	Command string
}

type subsystemReq struct {
	Name string
}

type envReq struct {
	Name  string
	Value string
}

type ptyReq struct {
	Term          string
	Cols, Rows    uint32
	Width, Height uint32
	Modes         string
}

type directTCPIP struct {
	DestHost string
	DestPort uint32
	SrcHost  string
	SrcPort  uint32
}

// forwardedTCPIP 는 서버가 forwarded-tcpip 채널을 열 때의 추가 데이터입니다(RFC 4254 §7.2).
type forwardedTCPIP struct {
	Addr     string
	Port     uint32
	OrigAddr string
	OrigPort uint32
}

type tcpipForward struct {
	BindAddr string
	BindPort uint32
}

type streamLocalForward struct {
	Path string
}

type exitStatus struct {
	Status uint32
}
