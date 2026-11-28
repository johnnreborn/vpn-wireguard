# CLAUDE.md

이 저장소에서 작업하는 Claude Code / AI 에이전트를 위한 가이드입니다. 사람이 읽는 문서는
[README.md](README.md)(실행·정책)와 [ARCHITECTURE.md](ARCHITECTURE.md)(내부 구조)입니다.

## 개요

Go 로 작성한 **투명 VPN 감사 프록시**입니다. WireGuard 풀터널의 TCP 트래픽을 `iptables REDIRECT` 로
로컬 프록시에 넘기면, 프록시는 원 목적지를 복원하고 L7 프로토콜을 탐지한 뒤 MITM 으로 종단해
(HTTP/1.1·h2·h2c·TLS·MySQL·SSH, HTTP/3 은 opt-in) 관찰·변조·차단하거나, 손대지 않고 그대로
통과(passthrough)시킵니다. TCP 외 트래픽은 패킷 소켓으로 감사하고, 생성한 방화벽 규칙으로 차단합니다.
모듈: `vpnproxy` (Go 1.22).

## 명령어

```bash
# 빌드 / vet / 포맷 — 커밋 전에 항상 실행
go build ./...
go vet ./...
gofmt -l .            # 아무것도 출력되지 않아야 함. 고칠 때는 `gofmt -w .`

# 테스트(저장소에 커밋됨): detect, policy, mysqlproxy, sshproxy, nontcp, transparent, httpproxy, refusal, quicproxy, audit, safe, cmd/proxy
go test -race ./...
# 파서 퍼징(시드는 위에서 실행됨). 대상별로: FuzzDecoders, FuzzHandshakeResponse, FuzzGreeting, FuzzSFTP, FuzzShell, ...
go test ./internal/mysqlproxy -run '^$' -fuzz FuzzDecoders -fuzztime 60s   # 실패 입력은 testdata/fuzz 에 남으니 확인 후 정리

# 전체 스택 (Docker, /dev/net/tun, NET_ADMIN 필요)
./run.sh                               # 사전 점검 + 빌드/compose up + 헬스체크 + 접속 정보 출력(clients/, certs/, logs/)
./run.sh revoke peer2                  # 피어 폐기 (reissue 로 새 키 발급)
docker compose --profile demo up -d    # 선택 사항: MySQL(172.28.0.11)/SSH(172.28.0.12) 백엔드
docker compose logs -f vpn-proxy       # 구조화된 JSON 감사 로그
docker compose kill -s HUP vpn-proxy   # config/proxy.yaml, config/policy.yaml 핫 리로드
docker compose exec vpn-proxy vpnproxy --check   # 설정·정책 검증(파일:줄 위치 표시)
docker compose exec vpn-proxy vpnproxy ctl info   # 접속 정보(ctl: health|info|peers|provision|revoke|reissue)
docker compose down

# IPv6 는 opt-in (기본 네트워크가 IPv4 전용이라 v6 가 없는 호스트에서도 run.sh 가 실패하지 않음)
docker compose -f docker-compose.yml -f docker-compose.ipv6.yml up -d
```

## 저장소 구조

`cmd/proxy` 디스패처(main)·VPN 서버 관리(vpn)·ctl·폐기 세션 · `internal/wgpeer` (키·PSK·UAPI·클라이언트 설정·접속 이벤트) ·
`internal/dnsproxy` (터널 DNS) · `internal/netguard` (피어 격리·내부망 보호) · `internal/portal` (CA 안내·관리 화면) ·
`internal/control` (ctl 소켓) · `internal/transparent` (SO_ORIGINAL_DST, ReadPrefixUntil,
FirstSpeaker, PeekClientHello, Splice, Reset, CloseAfterReply, CountingConn, IsLocalAddr) ·
`internal/detect` (Classify) · `internal/tlsmitm` (CA + 리프 인증서) · `internal/httpproxy`
(HTTP/TLS MITM, auditRT, 스트림 탭, 차단 응답) · `internal/quicproxy` (HTTP/3, opt-in) ·
`internal/mysqlproxy` · `internal/sshproxy` (CheckUpstream, 세션 릴레이, shellGuard, SFTP) ·
`internal/nontcp` (UDP/ICMP 감사, VPN_ACL) · `internal/refusal` (서버-우선 텍스트 프로토콜 거부
인사말) · `internal/policy` (Compile/Store, 규칙 평가·검증, 대상 선별, 정규화, 마스킹) · `internal/config` (YAML) ·
`internal/audit` (공통 필드·흐름 레지스트리·로테이션) · `internal/safe` (연결 단위 panic 격리). 자세한 내용은 ARCHITECTURE.md 를 참고하세요.

## 반드시 지켜야 할 불변식

1. **`./run.sh` 는 반드시 동작해야 합니다.** 채점용 진입점입니다. 컨테이너 빌드나 compose
   bring-up 을 깨뜨릴 수 있는 변경은 절대 반영하지 마세요. 인프라 변경(Dockerfile,
   docker-compose.yml, entrypoint.sh)은 반드시 검증하세요(`docker compose config`,
   `docker compose build`, 그리고 네트워크·컨테이너가 시작되는 단계까지 실제 bring-up).
2. **가용성 우선.** 지원하지 않거나 실패한 경로는 반드시 passthrough 나 깔끔한 실패(clean fail)로
   끝나야 합니다 — 살아 있는 트래픽을 손상시키거나 멈추게(hang) 해서는 절대 안 됩니다. 파싱은
   best-effort 로 하며 경계 검사를 거칩니다(예: MySQL `COM_STMT_EXECUTE` 디코딩은 로그 전용이며
   빈틈없이 방어 처리됨).
3. **비밀 정보를 커밋하지 마세요.** `wg-config/`(WireGuard 키, CA 키, SSH 호스트 키), `clients/`(피어 개인키, 관리자
   비밀번호), `certs/`, `logs/` 는 `.gitignore` 와 `.dockerignore` 에 있습니다. 빌드 컨텍스트에도 들어가면 안 됩니다. 커밋하기 전에 스테이징된 파일에 `*.key`, `*.pem`, `ca.crt`, `wg-config/` 가 절대
   포함되지 않았는지 확인하세요.
4. **정책은 불변(immutable)이며 핫 리로드됩니다.** 동작은 `config`/`policy` 로 바꾸고, `Compile` 의
   검증을 유지하세요(잘못된 설정은 거부, 리로드에 실패하면 실행 중인 정책 유지, 규칙 없이는 절대
   시작하지 않음: 마지막 정상 정책(last-known-good)으로 폴백하거나 시작을 거부).

## 유지해야 할 동작 (하나하나가 실제로 겪은 버그입니다 — 회귀시키지 마세요)

인프라:

- **`WG_PROCESS_FOREGROUND` 는 절대 설정하지 마세요.** 상속된 값이 있으면 wireguard-go 가 자기
  자신을 끝없이 re-exec 합니다(Go 의 `os.Getenv` 는 중복된 변수 중 첫 번째 값을 반환). 그래서 제어
  소켓을 처리하는 프로세스가 없게 됩니다. 오랫동안 환경 문제처럼 보였지만, 그렇지 않았습니다.
- **FORWARD 는 먼저 일치한 규칙이 적용됩니다(first-match):** `VPN_GUARD` → `VPN_ACL` → QUIC REJECT 는 반드시
  ACCEPT 규칙보다 앞에 있어야 합니다. 그렇지 않으면 QUIC "block" 이 오류 없이 조용히 무력화됩니다. 두 체인의 허용 규칙은
  ACCEPT 가 아니라 `RETURN` 입니다(허용 대상에도 뒤의 정책이 적용되어야 함). `VPN_GUARD` 는 entrypoint 가 "모두 거부"로
  만들고 프록시가 채웁니다.
- **`VPN_INPUT` 은 프록시 포트(8888)를 받아야 합니다.** 프록시 포트로 곧장 온 연결은 REDIRECT 가 아무것도 바꾸지 않아
  conntrack 이 DNAT 로 표시하지 않습니다. 막으면 시도가 감사에 남지 않습니다(E2E 에서 확인).
- **게이트웨이의 53·80 은 `nat PREROUTING` 에서 REDIRECT 보다 앞에서 `RETURN`** 해야 터널 DNS(TCP)와 CA 페이지가 닿습니다.
- **시그널:** bash 가 PID 1 이므로 entrypoint 가 HUP/TERM/INT 를 trap 해서 전달합니다.
- **`config/` 는 디렉터리로 마운트합니다.** 그래야 rename 방식으로 저장한 파일도 리로드 시 보입니다.
- **`run.sh` 는 컨테이너가 healthy 가 될 때까지 기다립니다**(`/run/vpnproxy.ready` + `vpnproxy ctl health`). 출력 디렉터리의
  파일은 이전 실행에서 남아 있을 수 있으므로 아무것도 증명하지 못합니다. 실패하면 원인과 조치를 출력하고 0 이 아닌 코드로 끝납니다.
  `run.sh` 는 실행 권한(755)이 있어야 합니다.
- **접속 설정(`PEERS`·`WG_ENDPOINT`·`WG_MTU`)을 compose 환경 변수로 옮기지 마세요.** 값이 바뀌면 컨테이너가 다시 만들어져
  모든 세션이 끊깁니다(AC-14 위반). `run.sh` 가 `ctl provision` 으로 실행 중인 서버에 반영합니다. 같은 이유로 `.dockerignore` 는
  `config/`·문서·`run.sh`·compose 파일을 빌드 컨텍스트에서 뺍니다.
- **피어는 기기마다 하나입니다**(`PEERS`, 기본 1). 피어 N 의 주소는 `10.13.13.(N+1)`·`fd00:13::(N+1)` 로 고정합니다.
  서버 피어의 AllowedIPs 는 `/32`·`/128` 만입니다. `PEERS` 를 줄여도 피어를 지우지 않고, 폐기한 피어는 `reissue` 전까지 되살리지
  않습니다. UAPI 로는 **바뀐 피어만** 보냅니다(`replace_peers` 금지: 모든 세션이 끊김). `peers.json` 이 손상되면 새 키를 만들지
  말고 시작을 거부합니다. 예전 `wg/server.key`·`client*.key` 는 이어받습니다.
- **피어 폐기는 업스트림 연결까지 닫습니다**(`sessions` → `CountingConn.Kill` + `transparent.Bind`). 클라이언트 쪽만 닫으면
  업스트림을 읽는 방향이 남습니다. 핸들러가 업스트림을 새로 다이얼하면 `transparent.Bind(client, up)` 를 부르세요.
- **출력 파일은 `HOST_UID` 소유로** 만듭니다(0600 설정을 sudo 없이 읽도록). 실행 중에 만드는 상태 파일도 마찬가지입니다.
- 터미널 QR 과 개인키·관리자 비밀번호는 **컨테이너 로그에 절대 출력하지 않습니다.**
- **`wireguard-go` 버전을 고정합니다**(Dockerfile `WIREGUARD_GO_VERSION`). `@latest` 로 두면, 빌드 이미지
  (`golang:1.24`, `GOTOOLCHAIN=local`)보다 높은 Go 를 요구하는 릴리스가 나오는 순간 빌드가 깨져 `./run.sh` 가
  실패합니다. 올릴 때는 의도적으로 올리고 bring-up 을 검증하세요.

탐지와 가용성:

- **분류는 포트나 메서드 목록이 아니라 실제 바이트 형식(wire format)으로 합니다.** HTTP 는
  `token SP target SP HTTP/…` 형식이고, TLS 는 실제 ClientHello 헤더가 있어야 합니다. RTSP, Redis
  inline 명령, 0x16 으로 시작하는 바이너리 프로토콜은 반드시 passthrough 로 남아야 하며, PROPFIND 는
  반드시 HTTP 로 남아야 합니다.
- **연결마다 띄우는 goroutine 은 모두 `defer safe.Recover(where, cleanup)` 로 감쌉니다.** Go 에서는 어느 goroutine 의 panic 이든
  프로세스 전체를 끝내므로, 빠뜨리면 파서 결함 하나가 모든 사용자의 터널을 끊습니다(인증 전 MySQL 길이 오버플로가 실제로 그랬음).
  새 `go func`, `time.AfterFunc` 콜백, 표준 라이브러리가 띄운 goroutine 에서 도는 우리 코드(WebSocket 프레임 로거 등)도 마찬가지입니다.
  cleanup 은 그 연결의 소켓만 닫고, 짝 goroutine 이 기다리는 `done` 신호는 먼저 등록한 defer 로 그래도 보내세요. 락은 `defer Unlock`.
  클라이언트·서버 바이트를 해석하는 새 파서에는 `Fuzz*` 대상을 추가하세요.
- **스니핑 타임아웃은 '언제 다이얼할지'를 정할 뿐, '검사할지 여부'를 정하지 않습니다.** 침묵하는
  클라이언트는 시간 제한 없이 `FirstSpeaker` 로 넘어가므로, 기다리는 것만으로는 감사를 피할 수 없습니다.
- **서버-우선 TLS**(IMAPS)는 교착(deadlock)되면 안 됩니다. **앱 전용 ALPN** 은 실제 서버의 것을
  그대로 미러링합니다. **half-close** 는 아직 데이터가 오가는 스트림을 절대 끊지 않습니다.
- **h2c 는 업스트림에도 h2c 로 유지합니다**(probe 후 실패하면 HTTP/1.1 로 폴백). `Upgrade: h2c` 의
  첫 요청도 마찬가지입니다. **CONNECT** 는 역프록시하지 않고 하이재킹해서 splice 합니다.
- **MITM 양 레그 모두 TLS 하한은 1.0** 이지만(레거시 상대를 위한 가용성), **h2 는 TLS 1.2 이상이고 h2 에 허용되는 스위트(TLS 1.3
  또는 ECDHE+AEAD)를 제안하는 클라이언트에만 제안합니다**(`maxClientTLS`, `h2Capable`). TLS 1.1 위나 CBC·정적 RSA 위의 h2 는 http2 서버가
  거절해 응답 없이 끊깁니다(RFC 7540 §9.2.2).
- **레거시 TLS 상대:** 클라이언트 쪽 leaf 는 `CertForHello`(ECDSA 우선, 못 쓰는 클라이언트에만 RSA)와 `compatSuites` 로 고르세요 —
  `Certificates` 에 ECDSA 하나만 넣으면 RSA 전용 클라이언트가 깨집니다. 업스트림은 `handshakeUpstream` 하나로 맺습니다: 첫 시도는
  `modernSuites`(go.mod 버전의 GODEBUG 기본값에 기대지 말 것 — go 1.22 기본값엔 3DES 가 남아 있음), 비호환 거절이면 레거시로 한 번 더,
  클라이언트 인증서 요청 때문이면 재시도 금지, 레거시로도 안 되면 `IncompatibleUpstreamError` → 서버 범위 통과 학습. MySQL 서버 레그는
  재연결 재시도가 불가능해 호환 스위트를 처음부터 허용합니다.
- **WebSocket-over-HTTP/2(RFC 8441)는 비활성화되어 있습니다.** `main()` 의
  `disableHTTP2ExtendedConnect` 가 `GODEBUG=http2xconnect=0` 으로 한 번 re-exec 합니다(x/net 은
  init 단계에서 환경 변수를 읽으므로 `//go:debug` 로는 닿지 않음. re-exec 해도 PID 는 그대로). 그러면
  브라우저는 HTTP/1.1 WebSocket 을 사용합니다.
- **피어 설정은 항상 `::/0` 을 터널로 보냅니다(풀터널).** 빼면 IPv6 가 있는 macOS·iOS·Linux
  클라이언트의 v6 가 VPN 을 우회해 감사·정책 밖으로 나갑니다. 서버에 v6 egress 가 있으면(v6 기본 경로
  감지) v6 를 IPv4 처럼 REDIRECT 하고, 없으면 `nat PREROUTING -i wg0 -j REDIRECT` 로 로컬로 돌린 뒤
  `INPUT` 에서 REJECT(TCP 는 `tcp-reset`, 그 밖은 `icmp6-adm-prohibited`) 합니다. 컨테이너는
  `/proc/sys` 가 읽기 전용이라 v6 포워딩을 켤 수 없고, 포워딩되는 v6 는 소리 없이 버려지므로 로컬로 돌려야
  즉시 거부됩니다. v6 를 **프록시로 종단하면 안 됩니다** — 연결이 된 뒤 업스트림에서 실패하면 v6 를 먼저 쓰는
  브라우저가 IPv4 로 폴백하지 않고 멈춥니다. SYN 단계 거부는 즉시 폴백됩니다. `--ipv6-egress` 로 상태를
  넘겨 거부된 v6 흐름(TCP 포함)을 `blocked` 로 감사합니다.
- **프록시 자신을 원 목적지로 한 연결은 정책보다 먼저 RST 로 끊습니다**(`dispatcher.isSelf`: 원 목적지가
  소켓의 로컬 주소와 같거나, 로컬 주소의 리스너 포트). 투명 프록시는 원 목적지로 다시 다이얼하므로, 막지
  않으면 `10.13.13.1:8888` 로의 연결 하나가 자기 자신으로의 재귀 접속을 끝없이 만들어 fd·메모리를 소진합니다.
  h3 mitm 의 업스트림 다이얼도 같은 이유로 리스너 자신을 거절합니다. accept 오류는 반드시 백오프합니다
  (`nextBackoff`). 쉬지 않고 재시도하면 초당 수십만 줄의 로그를 씁니다.
- **차단 응답은 탐지한 프로토콜의 형식으로 보냅니다.** HTTP 403 은 안쪽이 HTTP 일 때만 씁니다(h2c 는
  `WriteBlockedH2`, TLS 는 `WriteBlockedTLS` 가 ALPN·첫 바이트로 판별). 포트로 알 수 있는 서버-우선 텍스트
  프로토콜(FTP·SMTP·POP3·IMAP·Telnet, TLS 변형 포함)은 `refusal.Greeting`, 그 밖의 TCP 는 `transparent.Reset`
  (RST) 입니다. 응답을 쓴 뒤에는 `transparent.CloseAfterReply` 로 닫으세요. 읽지 않은 입력이 남은 채 닫으면
  커널이 RST 를 보내 응답이 버려집니다.

HTTP 평문:

- **ReverseProxy 는 `Rewrite` 로 씁니다(`Director` 금지).** Director 는 `X-Forwarded-For` 에 클라이언트
  (VPN 내부) 주소를 몰래 붙입니다. Rewrite 경로가 미리 지우는 클라이언트의 `Forwarded`/`X-Forwarded-*` 와
  쿼리(`cleanQueryParams`)는 `pr.In` 에서 그대로 되돌립니다. 정책이 정한 것 말고는 요청을 바꾸지 않습니다.
- 감사 로그의 헤더는 양 끝이 보낸 그대로입니다(`reqHeaders` 는 `proxyHandler` 가 컨텍스트에 담아 둔
  클라이언트 원본, `respHeaders` 는 업스트림 원본). 프록시가 바꾼 것은 `reqHeadersChanged`/`respHeadersChanged`
  (hop-by-hop 제외) 로만 남깁니다. `headerSample` 은 이름 순으로 정렬합니다.
- 본문을 관찰·변조할 수 있도록 `Accept-Encoding` 을 제거합니다.
- **유한 본문은 버퍼링해 재작성하고, chunked/SSE 본문은 스트리밍 치환합니다**(리터럴 치환, 즉시
  플러시, 경계에 걸친 매치 처리). 그래서 스트림은 절대 버퍼링되지 않고(첫 바이트 지연 없음) SSE 도
  변조할 수 있습니다. **본문 없는 응답(HEAD, 1xx, 204, 304)은 건드리지 않습니다** — 재작성하면
  HEAD 의 Content-Length 가 0 이 됩니다.
- 규칙은 원본 경로와 정규화 경로(퍼센트 디코딩, `..`/`//` 해석, `;params` 제거), 정규화된 호스트,
  그리고 TLS SNI 에 대해 매칭합니다.
- 로그에 남는 경로·본문·샘플은 `redactCreds`(쿼리/폼/JSON 자격증명 필드)를 거치고, 민감한 헤더는
  이름으로 마스킹합니다.
- **업스트림 TLS 는 `policy.VerifyUpstream` 으로 검증합니다**(TCP·h3 공용). 시스템 루트 + `upstream_tls.ca_file` 로
  SNI(없으면 목적지 IP) 이름까지 보며, `upstream_tls.insecure`(전역)·`insecure_hosts`(호스트별)만 예외입니다.
  `upstream_tls.insecure` 를 MySQL 의 `mysql.upstream_ca_file` 과 엮지 마세요. 검증 실패는 맨 502 가 아니라 사유를 담은
  페이지(`WriteUpstreamError`)로 돌려줍니다.
- **MITM 불가 TLS 는 자동 통과로 학습합니다**(`intercept.auto_bypass`, 기본 true). 범위를 원인에 맞추세요.
  서버 속성(mTLS 요구, 맺을 수 없는 업스트림 TLS)은 `learnServerBypass`(모든 클라이언트). 클라이언트의 인증서 거부는
  `learnClientBypass` — **그 클라이언트 IP 에만**, 그리고 그 클라이언트가 최근 프록시 인증서로 핸드셰이크를 마친 적이 있을 때만
  (`noteClientTrust`) 학습합니다. 전역으로 두거나 신뢰 조건을 빼면, CA 를 설치하지 않은 기기 하나가 모든 사용자의 감청을 6시간 끕니다.
  조회는 `AutoBypassed(src, dst, sni)`, 리로드 때 `ResetAutoBypass`. **HTTP 규칙이 걸릴 수 있는 호스트(`HTTPRulesMayMatch`)는
  적용에서 제외**하세요 — 핸드셰이크를 일부러 실패시켜 정책을 피하는 것을 막기 위해서입니다.
- leaf 인증서 캐시는 **크기 상한 LRU**(`maxLeafCache`)입니다. 발급마다 키를 생성하므로 무한히 쌓이면 안 됩니다.

- **`no-more-sessions@openssh.com` 은 전달하지 않고 소비합니다.** 그렇지 않으면 채널 open 을 앞질러
  도착할 수 있고, 그러면 sshd 가 연결을 끊습니다.
- **세션 종료:** 클라이언트 채널은 서버가 자기 쪽을 닫았고, 모든 출력을 다 썼고, 처리 중인 요청에
  모두 응답한 뒤에만 닫으세요. EOF 시점에 닫으면 출력이 잘리고 종료 상태(exit status)를 잃습니다.
- 포트 포워딩을 막는 규칙은 `-L`(`direct-tcpip`)과 `-R`(`tcpip-forward`, 되돌려 여는 채널 포함)을 따로 지정합니다. 차단된 SFTP 는 subsystem 을 실패시키는 대신, 요청을
  거부하는 SFTP 서버로서 응답합니다. 차단된 사용자와 ACL 에 걸린 연결은 "none" 으로 인증되므로
  비밀번호를 수집하지 않으며, 메시지는 세션 출력으로 받습니다.
- `shellGuard` 는 네트워크 쓰기를 하는 동안 절대 락을 쥐고 있지 않으며, 에코되지 않은 입력은 절대
  로그에 남기지 않습니다.
- **호스트 키를 내밀기 전에 `sshproxy.CheckUpstream` 으로 MITM 가능 여부를 확인합니다**(내민 뒤에는
  passthrough 로 되돌릴 수 없음). 공개키 전용(GitHub 등)이나 공통 알고리즘이 없는 서버는 passthrough
  (`ssh.block_uninspectable` 이면 메시지로 거부)입니다. 확인 연결은 `root` 의 `none` 인증만 보고 password/
  keyboard-interactive 콜백이 불리는 즉시 끊으므로 **자격증명을 절대 보내지 않습니다**. 확정 결과만 1시간
  캐시하고, 일시적 실패(끊김·시간 초과)는 캐시하지 않고 평소처럼 MITM 합니다.
- 서버가 되돌려 여는 `x11`·`auth-agent@openssh.com` 채널은 `forwarded-tcpip` 처럼 `HandleChannelOpen` 으로
  받아 릴레이해야 합니다. 빠뜨리면 x/crypto 가 "unknown channel type" 으로 거절해, 요청은 승인됐는데
  `-X`/`-A` 가 조용히 실패합니다. 에이전트·X11 은 `channel: [agent]`/`[x11]` 규칙으로 거부하며,
  요청(`x11-req`/`auth-agent-req`)과 되돌려 여는 채널(`reverseChannelVerdict`) **양쪽에서** 정책을 확인합니다.
- **호스트 키는 고정된 Ed25519 하나입니다**(PRD §4.3, `HostSigner`, `ssh_host_seed`). 2026-11-28 에 사용자가 "서버 키에서 파생"
  방식 대신 PRD 방식을 선택했습니다. fingerprint 를 `run.sh`·CA 안내 페이지에 공개합니다. 손상된 키 파일을 조용히 새로 만들지
  마세요. 실제 서버의 키 확인은 **업스트림 TOFU**(`ssh_known_upstreams.json`)가 대신합니다. 기록을 덮어쓰지 말고, 변경은
  경고하며 `ssh.block_on_host_key_change` 면 비밀번호를 보내기 **전에**(`HostKeyCallback`) 거부합니다. 거부할 때 `forgetProbe`
  를 불러야 다음 연결에서 사유 메시지가 보입니다.
- 모든 SSH 이벤트는 `peer.kv(...)`(src·dst·user 순)로 기록합니다.

MySQL:

- 업스트림 TLS 는 호스트 이름을 검증할 수 없습니다. 인증서 지문(fingerprint)을 로그로 남기거나
  `mysql.upstream_ca_file` 로 체인을 검증하세요. 이를 `upstream_tls.insecure` 와 엮지 마세요.
- greeting 에서 압축을 제거합니다. `splitQuery` 가 query attributes 를 처리하므로 앵커(`^`)를 쓴
  규칙과 로그가 실제 SQL 을 봅니다. 규칙은 주석을 제거한 형태로도 매칭합니다.
- **`LOAD DATA LOCAL INFILE` 을 모델링합니다:** 첫 응답이 `0xfb` 요청인 COM_QUERY 이후에는, 빈 종료
  패킷이 올 때까지 클라이언트 패킷을 (명령이 아니라) 원시 파일 데이터로 릴레이합니다 — 그렇지 않으면
  파일 바이트 `0x01` 이 COM_QUIT 으로 해석되어 연결이 끊깁니다.
- **다중 패킷 명령을 모아서 검사합니다**(`assembleQuery`). 명령은 16 MiB(`maxPacketPayload`)를 넘으면 쪼개지고
  명령 바이트는 첫 패킷에만 있으므로, 첫 패킷만 보면 패딩 뒤 문장이 감사·차단을 빠져나갑니다. **시퀀스 ≠ 0 인
  클라이언트 패킷은 명령이 아니라 진행 중인 교환**(연속 패킷, `COM_CHANGE_USER` 인증 응답)이므로 해석하지 않고
  그대로 넘기세요 — 데이터 바이트 `0x01` 을 COM_QUIT 으로 오인하면 안 됩니다. `COM_CHANGE_USER` 이후 감사는 새
  계정에 귀속합니다.
- **`max_query_bytes`(기본 64 MiB) 초과 쿼리는 거부하지 말고 무검사 릴레이하세요**(`flushRaw` 로 원래 프레이밍 유지).
  서버라면 받아들였을 쿼리를 상한 때문에 끊으면 가용성 원칙 위반입니다. 검사 못 한 사실은 `inspected:false` 로
  남깁니다. 차단 로그에는 `rule`·`match`·`sqlBytes` 를 넣습니다(긴 쿼리는 앞부분만 남으므로).
- **길이 인코딩 정수(lenenc)는 uint64 그대로 비교한 뒤에 `int` 로 바꾸세요**(`val > uint64(len(b)-adv)`). 먼저 `int` 로 바꾸면
  2^63 이상이 음수가 되어 검사를 통과하고 슬라이싱에서 panic 이 납니다 — 인증 전 `parseHandshakeResponse` 에서 실제로 프록시 전체를
  끝낼 수 있었습니다. 파서를 고치면 `FuzzDecoders`/`FuzzHandshakeResponse`/`FuzzGreeting` 을 돌리세요.
- `COM_STMT_EXECUTE` 디코딩은 로그 전용이며 모든 경계를 검사합니다. 인증 전 ERR 패킷에는 SQL-state
  블록을 넣지 않습니다.

정책과 로그:

- **핸들러는 `*policy.Policy` 가 아니라 `*policy.Store` 를 보관하고,** HTTP 요청 / MySQL 명령 / SSH
  채널마다 현재 정책을 로드합니다. 그래서 리로드가 이미 열린 연결에도 반영됩니다. 연결 레벨 검사(ACL,
  대상 선별)는 accept 시점의 스냅샷을 유지합니다.
- **QUIC 모드는 부팅 시점에 결정됩니다**(방화벽 규칙): `QUIC_MODE` 환경 변수 → `BLOCK_QUIC` →
  proxy.yaml `quic_mode` → block 순입니다. entrypoint 는 `vpnproxy --print-quic-mode` 로 파일 값을
  읽습니다. h3 mitm 은 SNI/포트 ACL 은 적용하지만 IP/CIDR ACL 이나 bypass 는 적용하지 않습니다(mitm
  에서는 원 IP 를 알 수 없음).
- **설정은 `proxy.yaml`(동작)과 `policy.yaml`(규칙, PRD §10)입니다.** 알 수 없는 키는 오류이고 오류에는 `파일:줄` 을 붙입니다.
  `version` 없는 정책(빈 파일)은 거부합니다. 매처 없는 규칙·빈 목록도 거부하며 전체 매칭은 `host: "*"` 처럼 명시합니다.
- **규칙은 처음 일치한 enforce 규칙이 이깁니다. monitor 규칙은 평가를 멈추지 않습니다**(dry-run 추가가 아래의 차단 규칙을
  끄면 안 됨). 가려진 규칙 검사(`covers`)는 거짓 양성이 없어야 합니다: `command_regex` 규칙은 셸 입력 줄에도 적용되므로
  채널 규칙에는 가려지지 않습니다.
- **내부망 보호는 두 곳에 있습니다.** TCP 는 디스패처(`netguard.Check`), UDP·ICMP 는 `VPN_GUARD`(`netguard.Render`). 순서를
  같게 유지하세요. **VPN 호스트(서버 루프백 포함)는 단일 주소(`/32`·`/128`) 허용 항목으로만 열립니다.** 허용 목록을 호스트 검사보다
  먼저 보면 `192.168.0.0/16` 하나로 호스트의 LAN 주소와 Docker 게이트웨이가, `0.0.0.0/1` 로는 서버의 127.0.0.1 까지 열립니다(실제 결함).
  호스트 주소에는 컨테이너의 기본 게이트웨이도 넣으세요 — `run.sh` 의 `hostname -I` 는 첫 기동 전에는 compose 브리지를 모릅니다
  (그래서 `compose up` 뒤에 수집합니다). 프록시가 스스로 주소를 해석해 다이얼하는 경로(HTTP/3 mitm)에도 가드를 적용해야 합니다(SSRF). 피어 간 통신과
  메타데이터는 허용 목록으로도 열 수 없습니다. E2E 백엔드는 `internal_network.allow` 에 등록해야 닿습니다.
- **관리 화면은 읽기 전용**이며 관리자 피어 + 비밀번호 + `Host` 검사를 모두 유지하세요. 개인키·감청 내용을 보여 주지 마세요.
- **감사 공통 필드는 `audit.Log` 가 `audit.StartFlow` 로 등록한 흐름에서 `src` 로 찾아 붙입니다**(`flow_id`·`peer`·`peer_key`·`l4`·
  `dst`·`host`·`action`·`rule_id`). 직접 넘긴 키는 덮어쓰지 않습니다. `proto`·`event` 는 다시 넘기지 마세요 — JSON 키가 중복되면
  로그 필터가 깨집니다. 정책 판정 레코드에는 `verdict.LogKV()` 를 붙이세요. 흐름 레코드는 `category: "flow"` 입니다.
- **모든 프로토콜 이벤트에 `src`(클라이언트 주소:포트)를 붙입니다.** 그래야 요청·쿼리·명령을 `flow` 레코드와
  이어 볼 수 있습니다. TCP 흐름은 시작(`accepted`/`blocked`/`dial-failed`)과 끝(`closed`: `bytes_up`·`bytes_down`·
  `duration_ms`, `CountingConn` 기준)을 모두 남깁니다. 비-TCP 추적기는 링크 로컬 제어 트래픽(NDP·RS·MLD)을 기록하지 않지만,
  IPv4 `169.254/16` 을 **목적지**로 한 패킷(메타데이터 접근 시도)은 기록합니다(`linkLocalControl`).
- 감사 로그의 자격증명 마스킹: HTTP 인증 헤더 + `redactCreds`(쿼리/본문), MySQL 쿼리 속 비밀 값
  (`RedactSQL`), SSH `env`(`RedactEnv`)와 인라인/exec 자격증명(`RedactCommand` — `API_TOKEN=` 처럼
  자격증명으로 보이는 환경 변수 할당도 마스킹).
- **IPv6 opt-in**(기본 compose 는 IPv4 전용이며, `docker-compose.ipv6.yml` 오버레이는
  `net.ipv6.conf.all.forwarding=1` 도 설정해 포워딩되는 v6 UDP/ICMP 가 동작하게 함)과 **QUIC 기본값
  `block`** 덕분에 `./run.sh` 는 어떤 호스트에서도 안전합니다.
- **리소스 상한은 정책이 아니라 환경변수/플래그로 둡니다.** 동시 연결은 `PROXY_MAX_CONNS`(`--max-conns`, 기본 8192,
  0=무제한). 상한 도달 시 리스너를 막지 말고 새 연결만 깔끔히 닫으세요(`dispatcher.acquire`/`overflow`) — 막으면
  WireGuard 핸드셰이크나 짧은 흐름이 장수 세션 뒤에서 굶습니다. leaf 인증서 캐시·DNS 동시 질의와 대응 표·SSH TOFU 기록도 상한을 둡니다.
  클라이언트가 좌우하는 자원 증가 경로(캐시·연결·goroutine)는 항상 묶어 두세요.

## 터널을 이용한 엔드투엔드 테스트

이 WSL2 샌드박스에서는 터널이 동작하므로, 데이터 경로나 클라이언트 호환성에 관한 변경은 실제
도구로 검증하세요. 단위 테스트를 통과한 프로토콜 코드가 이 환경의 실제 클라이언트에서 실패한 적이
있습니다(위의 SSH 항목 참고).

- 이미지와 백엔드를 전용 브리지 네트워크에서 실행하세요. 클라이언트 컨테이너는
  `--cap-add NET_ADMIN --device /dev/net/tun` 으로 띄우고, `wg setconf` 로 `clients/peer1.conf` 의 키를
  적용한 다음(`Address`·`DNS`·`MTU` 줄은 `wg` 가 모르므로 빼고 `ip` 로 설정), 엔드포인트를 제외한 모든 트래픽을 `wg0` 인터페이스로 라우팅하세요.
- 도구 이미지를 터널 너머로 구동하려면 클라이언트의 네트워크 네임스페이스를 공유하세요:
  `docker run --network container:<client> mysql:8.0 mysql ...`.
- 실패할 때마다 프록시 없이 같은 명령을 직접 실행한 결과와 비교하세요.
- 로그는 운영자의 필터가 하듯이 JSON 을 파싱해서 확인하세요.
- bring-up 테스트는 컨테이너·포트·서브넷 값을 바꾼 트리 사본에서 하세요. 그래야 기존 스택에 영향을
  주지 않습니다.

## 터널 없이 테스트하기

프록시의 앱 로직은 격리된 상태로도 테스트합니다. `Target{Dst: <addr>}` 로 핸들러가 `httptest` 서버를
가리키게 하거나, 루프백 `net.Listen`/`net.Pipe` 로 구동하거나, 순수 함수를 단위 테스트하세요.
`sshproxy` 테스트는 OpenSSH 의 메시지 순서를 따르는 인프로세스 서버를 사용합니다. 동작을 바꿀 때는
이 테스트들을 확장하세요. 일회용 바이너리는 scratchpad 에 두세요.

## 관례

- 구조화된 로깅만 사용합니다: `audit.Log(proto, event, k, v, ...)` → stdout 에 JSON 출력.
- 핸들러는 `net.Conn` 을 받습니다(그래야 prefix-replay 래퍼를 그대로 끼워 넣을 수 있음).
- 클라이언트-우선 프로토콜(TLS/HTTP/h2c/SSH)은 포트와 무관하게 클라이언트 바이트로, 서버-우선
  프로토콜(MySQL)은 서버 바이트로 식별합니다. `mysql.ports`/`ssh.ports` 는 힌트일 뿐이며, MySQL
  포트에서 클라이언트를 기다리지 않는 것과 차단 시 어떤 프로토콜로 응답할지를 정하는 데만 쓰입니다.
- 프로토콜 추가: 새 `internal/<proto>proxy` 핸들러 + `serveClientFirst` 또는 `serveSilent` 에 분기
  추가(+ detect 시그니처). ARCHITECTURE.md §9 를 참고하세요.
- 코드 주석은 한글(합니다체)로 씁니다. 식별자·프로토콜명·코드 조각은 영어 그대로 두고, 식별자 뒤의
  조사는 띄어 씁니다(`// Classify 는 …`). `//go:build` 같은 지시문은 건드리지 않습니다.
