# ARCHITECTURE

VPN Audit Proxy의 내부 구조·데이터 흐름·설계 판단을 정리한 문서입니다. 실행 방법과 정책 예시는
[README.md](README.md), 기여/작업 가이드는 [CLAUDE.md](CLAUDE.md) 를 참고하세요.

---

## 1. 한눈에 보기

공식 WireGuard 클라이언트가 **풀터널(0.0.0.0/0, ::/0)** 로 보낸 트래픽을 VPN 서버(=프록시 컨테이너)가
받아, 커널 `iptables REDIRECT` 로 로컬 투명 프록시에 유입시킵니다. 프록시는 각 연결의 **원 목적지를
복원(SO_ORIGINAL_DST)** 하고 **애플리케이션 프로토콜을 식별**하여,

- 관심 프로토콜(HTTP/1.1·h2·h2c·TLS·MySQL·SSH, 선택적으로 HTTP/3)은 **종단(MITM)** 해 평문 수준으로
  관찰·변조·차단하고,
- 그 외 트래픽은 **무손실 passthrough** 하여 가용성을 보장합니다.

```
┌──────────────┐  WireGuard UDP/51820    ┌────────────────────── vpn-proxy container ──────────────────────┐
│ 공식 WG 클라  │ ───────────────────────▶│ wireguard-go → wg0 (10.13.13.1/24, fd00:13::1/64)                │
│   이언트      │◀───────────────────────│        │                                                          │
└──────────────┘  full-tunnel 0.0.0.0/0  │  iptables PREROUTING -i wg0 -p tcp -j REDIRECT --to 8888         │
                  + ::/0                  │  ip6tables PREROUTING -i wg0 -p tcp -j REDIRECT --to 8888        │
                                          │  (quic_mode inspect: udp/443 REDIRECT --to 8889)                │
                                          │        │                                                          │
                                          │        ▼                                                          │
                                          │  ┌───────────────────────── cmd/proxy (dispatcher) ──────────┐  │
                                          │  │ OriginalDst → 원 IP:Port 복원                               │  │
                                          │  │ 프로토콜 식별 (클라이언트/서버 첫 바이트)                   │  │
                                          │  │ netguard(내부망 보호) · EvalConn(연결 규칙) · Intercepted?  │  │
                                          │  │   ├ TLS   → httpproxy.HandleTLS (SNI 인증서 발급 MITM)      │  │
                                          │  │   ├ HTTP  → httpproxy.Serve (h1 / h2c)                      │  │
                                          │  │   ├ MySQL → mysqlproxy.Handle                               │  │
                                          │  │   ├ SSH   → sshproxy.Handle                                 │  │
                                          │  │   └ 그 외 → transparent.Passthrough                         │  │
                                          │  └─────────────────────────────┬──────────────────────────────┘  │
                                          │  (별도) quicproxy — HTTP/3 UDP :8889 (quic_mode inspect)         │
                                          │  (별도) nontcp — wg0 패킷 소켓 감사 + VPN_GUARD·VPN_ACL 체인       │
                                          │  10.13.13.1 — DNS(:53) · CA 안내 페이지/관리 화면(:80)           │
                                          │                MASQUERADE │ (eth0)                                │
                                          └───────────────────────────┼─────────────────────────────────────┘
                                                                       ▼
                                                                실제 서버 / 인터넷
```

전제: 운영자가 VPN 서버·프록시를 모두 통제하고 클라이언트에 **자체 Root CA 를 신뢰 설치**하는
사내 감사/DLP 게이트웨이 형태. 공개 Root CA 없이 TLS 를 경고 없이 종단하기 위한 필수 조건입니다.

---

## 2. 네트워크 / 런타임 레이아웃

| 요소 | 값 | 비고 |
|------|-----|------|
| WireGuard 리슨 | `UDP WG_PORT`(기본 51820) | 유저스페이스 `wireguard-go`(커널 모듈 불필요) |
| wg0 주소 | `10.13.13.1/24`, `fd00:13::1/64` | 피어 N 은 `10.13.13.(N+1)`, `fd00:13::(N+1)` 로 고정 |
| 터널 서비스 | `10.13.13.1:53`(DNS, UDP·TCP), `:80`(CA 안내·관리) | `internal/dnsproxy`, `internal/portal` |
| 투명 프록시(TCP) | `:8888` | iptables REDIRECT 대상 |
| HTTP/3 프록시(UDP) | `:8889` | `quic_mode: inspect` 일 때만 |
| 컨트롤 소켓 | `/run/vpnproxy/control.sock` | `vpnproxy ctl`(provision·revoke·reissue·info·health) |
| 볼륨 | `/config`(비공개 상태), `/clients`, `/certs`, `/logs`, `/etc/vpnproxy`(읽기 전용) | `./wg-config`, `./clients`, `./certs`, `./logs`, `./config` |
| Docker 네트워크 | `172.28.0.0/16` (기본), `fd28:28:28::/64` (opt-in) | v6 는 `docker-compose.ipv6.yml` 오버레이 |
| 데모 백엔드 | MySQL `172.28.0.11`, SSH `172.28.0.12` | `--profile demo`, 내부망 허용 목록에 등록됨 |

핵심 패킷 경로(`docker/entrypoint.sh`):

- `nat PREROUTING -i wg0 -d 10.13.13.1 -p tcp --dports 53,80 -j RETURN` → `-p tcp -j REDIRECT --to-ports 8888` (+ ip6tables REDIRECT)
- `nat POSTROUTING -s <wg> -o <defout> -j MASQUERADE` (+ v6)
- `filter FORWARD -i wg0`: `VPN_GUARD` → `VPN_ACL` → QUIC REJECT → `ACCEPT` 순서. FORWARD 는 먼저 일치한 규칙이 이기므로 **REJECT 는 항상 ACCEPT 앞**이어야 합니다.
  - `VPN_GUARD`: 피어 격리·내부망 보호(`netguard.Render`). 허용 대상은 ACCEPT 가 아니라 `RETURN` 이라 뒤의 정책이 계속 적용됩니다.
    entrypoint 가 "모두 거부"로 만들어 두고 프록시가 채웁니다(fail-closed). 판단 순서는 `Check` 와 같습니다: 메타데이터·터널 대역 거부 →
    VPN 호스트의 단일 주소 허용 항목 → 호스트·루프백 거부 → 나머지 허용 항목 → 내부 대역 거부. 대역 항목이 호스트보다 뒤에 있어야
    대역 허용이 호스트를 열지 않습니다. 호스트 주소는 컨테이너 인터페이스, **기본 게이트웨이**(`DefaultGateways`, Docker 브리지의 호스트 쪽),
    `run.sh` 가 기동 뒤 알려 주는 `hostname -I`, Endpoint 주소입니다.
  - `VPN_ACL`: 정책의 `any`/`udp` 연결 규칙(`nontcp.ApplyACL`). 허용 규칙은 `RETURN` 입니다.
- `filter INPUT -i wg0 -j VPN_INPUT`: REDIRECT 된 연결, 게이트웨이의 DNS·웹·ping, 프록시 포트(RST 하고 기록)만 받고 나머지는 거부합니다.
  게이트웨이 주소는 `wg0` 와 `lo` 밖의 인터페이스에서는 버립니다.
- QUIC(UDP/443, PRD §7.1): `block_for_fallback`→FORWARD REJECT, `inspect`→`REDIRECT --to-ports 8889`, `passthrough`→무처리. 모드는 부팅 시
  `QUIC_MODE`→`BLOCK_QUIC`→`vpnproxy --print-quic-mode`(proxy.yaml `quic_mode`)→`block_for_fallback` 순으로 정하고, 예전 이름(`block`·`mitm`)을
  정규화해 내보내므로 방화벽과 프록시가 일치합니다.
- **IPv6 는 항상 터널로, 처리는 외부 경로에 따라**: 피어 설정은 언제나 v6 주소(ULA)와 `::/0` 을 담습니다. 빼면 IPv6 가 있는
  클라이언트(macOS·iOS·Linux)의 v6 가 VPN 을 우회해 감사·정책 밖으로 나갑니다. 외부 경로(`ip -6 route show default` + ip6tables)가
  있으면 v6 REDIRECT/forwarding 으로 IPv4 와 똑같이 가로채고, 없으면 `nat PREROUTING -i wg0 -j REDIRECT` 로 로컬로 돌린 뒤
  `INPUT` 에서 REJECT(TCP 는 `tcp-reset`, 그 밖은 `icmp6-adm-prohibited`) 합니다. 컨테이너는 v6 포워딩이 꺼져 있어(`/proc/sys` 읽기 전용)
  포워딩되는 v6 는 소리 없이 버려지므로, 로컬로 돌려야 즉시 거부할 수 있습니다. v6 를 프록시로 종단하면 업스트림 실패 때 브라우저가
  "연결은 되고 업스트림은 실패"로 멈추지만, SYN 단계에서 거부하면 곧바로 IPv4 로 넘어갑니다. 프록시는 `--ipv6-egress` 로 이 상태를 받아
  거부된 v6 흐름을 `blocked` 로 감사합니다. 모든 v6 규칙은 guarded 라 v6 미지원 환경에서도 bring-up 이 깨지지 않습니다.

엔트리포인트 주의점:

- **`WG_PROCESS_FOREGROUND` 를 설정하면 안 됩니다.** wireguard-go 는 자신을 재실행해 데몬이 되며 이때 이 변수를 `1` 로 덧붙이는데,
  Go 의 `os.Getenv` 는 중복 키의 **첫 값**을 돌려줍니다. 상속된 `0` 이 있으면 자식이 다시 데몬화하기를 끝없이 반복하고, 제어 소켓을 처리하는
  프로세스가 없게 됩니다. 소켓 파일을 15초까지 기다리고 프록시의 UAPI 호출에도 시간 제한을 두어, 어떤 원인이든 조용히 멈추지 않게 합니다.
- PID 1 은 bash 이고 Docker 는 PID 1 에만 시그널을 보내므로, HUP/TERM/INT 를 `trap` 으로 프록시에 전달합니다.
- `vpnproxy ctl health` 가 성공하면(피어 설정, 방화벽, DNS, 웹 페이지 모두 준비) `/run/vpnproxy.ready` 를 만듭니다. compose healthcheck 는 이 파일과
  health 를 함께 확인하고 `run.sh` 는 healthy 를 기다립니다. 컨테이너 안의 파일이라, 볼륨에 남은 이전 실행의 결과물을 성공으로 오인하지 않습니다.

### 피어 수명주기 (`internal/wgpeer`, `cmd/proxy/vpn.go`)

- 상태는 `/config/peers.json`(0600, 원자적 교체)에 둡니다: 서버 키, 피어별 키·PSK·폐기 여부, 접속 설정(Endpoint·MTU·VPN 호스트 주소).
  **접속 설정은 환경 변수가 아닙니다.** 환경 변수가 바뀌면 compose 가 컨테이너를 다시 만들어 모든 세션이 끊기므로, `run.sh` 는
  `vpnproxy ctl provision` 으로 실행 중인 서버에 반영합니다. 같은 이유로 `.dockerignore` 는 `config/`·문서·`run.sh` 를 빌드 컨텍스트에서 뺍니다.
- 예전 배치의 `wg/server.key`, `wg/client*.key` 는 같은 번호의 피어가 이어받습니다.
- `Sync` 는 UAPI 로 **바뀐 피어만** 보냅니다(`replace_peers` 를 쓰지 않음). 서버 피어의 AllowedIPs 는 그 피어의 `/32`·`/128` 뿐입니다.
- 폐기: 상태 저장 → 장치에서 제거(핸드셰이크 즉시 거부) → 그 터널 주소의 세션 종료. 디스패처는 흐름을 `sessions` 에 등록하고,
  `CountingConn.Kill` 은 `transparent.Bind` 로 묶인 업스트림까지 닫습니다. 클라이언트 쪽만 닫으면 업스트림을 읽는 방향이 남기 때문입니다.
  PEERS 를 줄여도 지우지 않고, 폐기한 피어는 `reissue` 전까지 되살아나지 않습니다.
- `Monitor` 는 10초마다 UAPI 상태를 읽어 `connect`/`roaming`/`inactive`/`config-sharing-suspected` 이벤트를 만듭니다.

---

## 3. 패키지 구조와 책임

```
cmd/proxy/               진입점. main(Accept 루프·디스패처·SIGHUP 리로드), vpn(피어·가드·DNS·포털·접속 이벤트), ctl, sessions.
internal/wgpeer/         피어 키·PSK·주소 영속화, UAPI 동기화, 클라이언트 설정·QR, 접속 이벤트 판정.
internal/dnsproxy/       터널 DNS 리졸버(UDP·TCP), 질의 감사, 피어별 IP→도메인 대응(TTL).
internal/netguard/       피어 격리·내부망 보호 판정과 VPN_GUARD 방화벽 규칙.
internal/portal/         CA 안내 페이지·다운로드, 관리 화면(관리자 피어 + 비밀번호, Host 검사, 잠금).
internal/control/        vpnproxy ctl 유닉스 소켓 API.
internal/transparent/    투명 인터셉트 1차 요소: ReadPrefixUntil(prefix-replay), FirstSpeaker, PeekHello,
                         Splice/Passthrough, SO_ORIGINAL_DST(v4/v6, origdst_linux.go + 비-linux 스텁).
internal/detect/         형식 기반 프로토콜 분류(Classify) + 서버 첫 바이트 판별(MySQL greeting, SSH 배너).
internal/tlsmitm/        로컬 Root CA 적재/생성, SNI 별 leaf 인증서 동적 발급(공유 ECDSA P-256 키, 쓸 수 없는 클라이언트용 RSA-2048, 7일)·크기 상한 LRU 캐시,
                         호환 스위트 목록(Modern/CompatCipherSuites).
internal/httpproxy/      TLS 종단 MITM, HTTP/1.1·h2·h2c·SSE·WebSocket 역프록시, 정책·감사·변조(auditRT).
internal/quicproxy/      HTTP/3(QUIC) 종단 MITM(quic-go http3). quic_mode inspect 전용.
internal/mysqlproxy/     MySQL 핸드셰이크 릴레이, 쿼리 감사/차단/변조, prepared-stmt 파라미터 디코딩.
internal/sshproxy/       SSH MITM(패스워드/keyboard-interactive, 고정 호스트 키 + 업스트림 TOFU), MITM 가능 여부 사전 확인(CheckUpstream),
                         세션/SFTP/포워딩(에이전트·X11 포함) 감사·차단·변조, 대화형 입력 감사.
internal/refusal/        차단 시 서버-우선 텍스트 프로토콜(FTP·SMTP·POP3·IMAP·Telnet)의 거부 인사말.
internal/nontcp/         UDP·ICMP 등 비 TCP 흐름 감사(패킷 소켓), ACL 방화벽 규칙 생성·적용.
internal/policy/         설정·규칙 컴파일, 검증(중복·가려진 규칙·DB 도구 경고)·평가, 경로/호스트/SQL 정규화, 원자적 Snapshot/Store(핫 리로드).
internal/config/         proxy.yaml·policy.yaml 엄격 파싱(파일:줄 오류) + 환경변수 오버라이드.
internal/audit/          JSON Lines 로깅, 흐름 레지스트리로 공통 필드(flow_id·peer·host·action·rule_id) 부여, 파일 로테이션·보존.
internal/safe/           연결 단위 panic 격리(Recover, Go). 연결마다 띄우는 goroutine 은 모두 이것으로 감쌈.
```

의존 방향은 단방향입니다: `cmd/proxy` → 각 프로토콜 핸들러 → `policy`/`config`/`audit`/`tlsmitm`/
`transparent`. 핸들러끼리는 서로를 import 하지 않아 프로토콜 추가가 국소적입니다.

---

## 4. 연결 수명주기 (`dispatcher.handle`)

1. **원 목적지 복원** — `transparent.OriginalDst(tcpConn)` 가 로컬 주소 패밀리를 보고 v4/v6
   `getsockopt(SO_ORIGINAL_DST)` 를 호출해 pre-DNAT 목적지 `netip.AddrPort` 를 돌려줍니다.
   **원 목적지가 프록시 자신이면**(REDIRECT 되지 않아 소켓의 로컬 주소와 같거나, 이 호스트 주소의 리스너 포트) 어떤 정책보다 먼저
   RST 로 끊습니다. 그대로 두면 자기 자신으로 다시 다이얼하는 일이 끝없이 이어져 연결 하나(`10.13.13.1:8888`)로 fd·메모리를
   소진시킵니다. 이후 conn 은 `transparent.CountingConn` 으로 감싸 방향별 바이트를 세고, 핸들러가 끝나면 `flow`/`closed` 를 남깁니다.
   그다음 `netguard.Check` 로 **내부망 보호**를 적용합니다(차단이면 클라이언트 바이트를 읽지 않고 RST). 흐름마다 `audit.StartFlow` 로
   `flow_id` 를 만들고 host 를 SNI → 이 피어의 DNS 대응 → 목적지 IP 순으로 정합니다.
2. **정책 스냅샷 로드** — `store.Load()` 로 현재 `{Cfg, Pol}` 스냅샷을 읽습니다(락 없는 atomic read).
3. **클라이언트 첫 바이트 대기** — `transparent.ReadPrefixUntil` + `detect.Classify`. 포트와 무관합니다.
   - 대기 시간: 기본 `sniff_timeout_ms`(300ms, PRD §6.2), client-first 힌트 포트(80/443/…)는 5s, MySQL 포트는 0(클라이언트가 greeting 을 기다리므로).
   - 첫 바이트가 도착했는데 아직 판단할 수 없으면(`NeedMore`) 읽을 때마다 5s 씩 더 기다립니다.
4. **판단**
   - **바이트가 있으면** `serveClientFirst`: TLS 면 `PeekHello` 로 ClientHello(SNI, 지원 알고리즘)를 먼저 읽고(재생 가능), 먼저 인스펙션 여부를
     정합니다(`bypassReason`: 대상 선별 → 자동 통과 → ECDSA·RSA leaf 를 모두 쓸 수 없는 클라이언트(`CA.ClientSupportsLeaf`)). 그다음 ACL →
     통과(bypass) 또는 핸들러 순. 인스펙션 여부를 ACL 보다 먼저 정하는 것은 차단 응답이 그것에 따라 달라지기 때문입니다(5번).
   - **침묵하면** `serveSilent`: ACL(차단이면 업스트림에 **연결하지 않음**, 포트 힌트로 MySQL ERR/SSH 배너 후 인증 실패/종료) →
     `Pol.MayIntercept`(어떤 프로토콜로 드러나도 대상이 아니면 바로 통과) → 업스트림 연결 후 `transparent.FirstSpeaker` 로 **시간 제한 없이**
     먼저 말하는 쪽을 기다립니다.
     - 서버가 먼저: MySQL greeting·`SSH-` 배너면 그 프로토콜로 대상 선별을 평가해, 대상이 아니면 이미 연결한 업스트림과 무변조 splice,
       대상이면 `mysqlproxy.Handle`·`sshproxy.Handle`. 그 외 → 무변조 splice(지연 없음).
     - 클라이언트가 먼저: 이어서 분류. 인식되면 `serveClientFirst` 로, 아니면 splice.
5. **연결 규칙** — `Pol.EvalConn(...)`(any·tcp·tls 규칙) 이 차단이면 탐지한 프로토콜의 형식으로 차단 응답:
   HTTP/1.1→403 페이지, h2c→HTTP/2 403(`WriteBlockedH2`), 인스펙션 대상 TLS→종단 후 안쪽에 맞게(`WriteBlockedTLS`: ALPN 이나 첫 바이트가
   HTTP 면 403, IMAPS 등 서버-우선 텍스트 프로토콜은 거부 인사말, 그 밖은 close_notify), 인스펙션하지 않는 TLS→프록시 인증서 없이 TLS
   `access_denied` alert(`transparent.RejectTLS`, PRD §10.2), MySQL→ERR(1045), SSH→`SSH_MSG_USERAUTH_BANNER` 후 인증 실패(`sshproxy.RejectConn`),
   그 밖의 TCP→포트로 알 수 있는 서버-우선 텍스트 프로토콜(FTP·SMTP·POP3·IMAP·Telnet)이면 `refusal.Greeting`(421·554·-ERR·* BYE·텍스트),
   아니면 RST(`transparent.Reset`). 응답 뒤에는 `transparent.CloseAfterReply` 로 쓰기를 먼저 닫고 남은 입력을 비웁니다. 읽지 않은 입력이
   남은 채 닫으면 커널이 RST 를 보내 응답이 버려질 수 있습니다.
6. **대상 선별** — `Pol.Intercepted(InterceptTarget{ip, port, sni, protocol})`(PRD §6.4)가 false 거나 자동 통과 대상이면 무변조 passthrough(흐름 로그는 남김).
7. **핸들러 디스패치** — TLS/HTTP/MySQL/SSH/Passthrough 로 분기. SSH 는 `Pol.SSHIntercept()` 가 false 면 passthrough.

왜 이렇게 나눴는가: 스니핑 타임아웃이 곧 "감사 포기"이면 첫 바이트를 늦추는 것만으로 정책을 피할 수 있습니다. 여기서 타임아웃은 **언제 업스트림을
연결할지**만 정하고, 분류는 누가 먼저 말하든 끝까지 이뤄집니다. 서버-우선 프로토콜은 배너가 오는 즉시 전달됩니다.

`ReadPrefixUntil` 과 `FirstSpeaker` 는 읽은 바이트를 **그대로 재생(prefix-replay)하는 conn 래퍼**를 돌려줍니다. bufio 기반
피킹과 달리, 읽기 데드라인이 한 번 발화해도 **이후 읽기에 에러가 래치되지 않습니다**.

### 분류 규칙 (`detect.Classify`)

| 입력 | 결과 | 이유 |
|------|------|------|
| `0x16 03 0x len len 01` | TLS | 첫 바이트만 보면 0x16 으로 시작하는 바이너리 프로토콜이 깨짐 |
| `SSH-` | SSH | RFC 4253 식별 문자열 |
| `token SP target SP HTTP/…` | HTTP/1 | 메서드 목록이 아니라 형식으로 판단. WebDAV·사용자 정의 메서드 포함 |
| `PRI * HTTP/2.0` | h2c | HTTP/2 preface |
| `GET /path⏎` | HTTP/1 | HTTP/0.9 형태. 답하는 서버가 있으므로 정책을 피하면 안 됨(프록시가 400) |
| 앞선 CR/LF, 연속 공백 | 위와 같이 처리 | 허용하는 서버가 있으므로 "HTTP 아님"으로 보면 우회가 됨 |
| `OPTIONS rtsp://… RTSP/1.0`, `GET foo⏎` | Unknown | 버전 토큰·대상 형식이 HTTP 가 아님 → passthrough |

---

## 5. 동시성 모델

- `Accept` 루프는 연결마다 goroutine 1개(`go d.handle(c)`) — 공유 가변 상태 없음. 동시 연결은 `PROXY_MAX_CONNS` 로 상한을 둡니다.
- **panic 격리**(`internal/safe`): Go 에서는 어느 goroutine 이든 recover 되지 않은 panic 이 프로세스 전체를 끝내므로, 연결마다 띄우는
  goroutine(디스패처, MySQL 서버 읽기, SSH 연결·채널·세션 요청, TLS 관찰 릴레이, splice, `time.AfterFunc` 콜백, 비-TCP 캡처)은 모두
  `defer safe.Recover(where, cleanup)` 로 감쌉니다. panic 이 나면 스택을 기록하고 그 연결의 소켓만 닫으며, 짝을 이루는 goroutine 이
  기다리는 신호(`done`)는 그래도 보냅니다(먼저 등록한 defer 가 마지막에 실행). 락은 `defer Unlock` 으로 잡아 panic 중에도 풀립니다.
  ReverseProxy 가 WebSocket 업그레이드 뒤 띄우는 복사 goroutine 은 표준 라이브러리가 recover 하지 않으므로, 그 안에서 도는 프레임
  로거는 panic 시 로깅만 끄고 릴레이는 계속합니다. net/http·http2·quic-go 의 핸들러 panic 은 각 라이브러리가 recover 합니다.
- 각 핸들러는 **양방향 스트림을 독립 goroutine 으로** 복사하고, 한쪽 종료 시 half-close 를 전파
  (`transparent.Splice`). half-close 후에도 데이터가 흐르는 동안은 끊지 않으며, 5분간 완전히 멈춰야 정리합니다.
- 정책은 **불변(immutable) 스냅샷**. 리로드는 새 스냅샷을 컴파일해 `atomic.Pointer` 로 교체하므로,
  진행 중 연결은 일관된 뷰를 유지하고 신규 연결만 새 정책을 봅니다(락/경합 없음).
- MySQL 커맨드 구간은 client→server 루프 + server→client relay goroutine 2개가 **mutex 로 보호된
  writeClient** 를 공유. prepared-stmt 테이블도 mutex 로 보호.
- SSH 대화형 입력 감사(`shellGuard`)는 stdin 과 서버 출력 양쪽에서 호출되며, 네트워크 쓰기 중에는 락을 잡지 않습니다.
  잡으면 양방향 흐름 제어 창이 서로를 기다리며 멈출 수 있습니다.

---

## 6. 프로토콜별 처리

### 6.1 TLS 종단 MITM (`httpproxy.HandleTLS`, `tlsmitm`)
- `tls.Server` + `GetConfigForClient` 로 **ClientHello 의 SNI** 에 맞는 leaf 인증서를 `CA.CertForHello(sni, hello)` 로 즉석 발급해 종단. SNI 없으면
  목적지 IP 를 IP SAN 에 넣습니다. leaf 는 **ECDSA P-256 키 하나**(`CA.leafKey`, 프로세스마다 생성)를 같이 쓰고 유효기간 7일, NotBefore 는
  1시간 앞당깁니다. **크기 상한 LRU 캐시**(`maxLeafCache`=1024)로 재사용하되, 만료가 하루 안으로 다가온 항목은 다시 발급합니다.
  클라이언트 구간 스위트는 `CompatCipherSuites`(Go 기본 + 정적 RSA·3DES·CBC-SHA256, RC4 제외)를 허용하되 선호 순서는 Go 가 정하므로
  최신 클라이언트는 그대로 ECDHE·AEAD/TLS 1.3 을 씁니다.
- **ECDSA 를 쓸 수 없는 클라이언트**(RSA 인증 스위트만 제안)에는 **RSA-2048 leaf** 를 줍니다(PRD §8.1). `CA.LeafFor` 가
  `ClientHelloInfo.SupportsCertificate` 로 ECDSA, 그다음 RSA 순으로 시험하며, RSA 키는 처음 필요할 때 `sync.Once` 로 한 번만 만듭니다
  (ECDSA 클라이언트만 있으면 만들지 않음). 캐시 키는 `(이름, 종류)` 라서 클라이언트의 SNI 로 다른 종류의 항목을 덮을 수 없습니다.
  판정에 쓰는 설정(바깥 `tls.Config`, `PeekHello`)에는 반드시 `CompatCipherSuites` 가 있어야 합니다(기본값에는 정적 RSA 가 없음). 두 leaf 를
  모두 쓸 수 없는 클라이언트는 핸드셰이크를 시작하면 되돌릴 수 없으므로 디스패처가 `PeekHello` 결과로 통과시킵니다. HTTP 차단 규칙이
  걸릴 수 있는 호스트(`HTTPRulesMayMatch`)는 TLS 설정만 바꿔 정책을 피할 수 없도록 통과시키지 않습니다.
- **ALPN 은 업스트림이 정합니다**(`prime.go`, PRD §8.2). `GetConfigForClient` 안에서 클라이언트의 SNI·ALPN 목록으로 업스트림과 먼저
  핸드셰이크하고(`primeUpstream`), 업스트림이 고른 ALPN 하나(없으면 없음)를 클라이언트에게 제안합니다. **h2 를 쓸 수 없는 클라이언트**
  (TLS 1.2 미만, 또는 TLS 1.3 도 이번에 줄 leaf 의 키 종류에 맞는 ECDHE+AEAD 도 없음 — `h2Capable`)는 업스트림에 보내는 목록에서도 h2 를 뺍니다. HTTP/2 는 CBC 위에서
  쓸 수 없어(RFC 7540 §9.2.2) http2 서버가 연결을 거절하기 때문입니다.
  - 먼저 맺은 연결은 그 클라이언트 연결의 첫 업스트림으로 씁니다. HTTP 는 Transport 의 첫 `DialTLSContext` 가 `take()` 하고, 비-HTTP 는
    `claim()` 해서 중계합니다. 5초(`primedMaxAge`) 넘게 쓰이지 않은 연결은 버리고 새로 맺습니다 — preconnect 뒤 늦은 첫 요청에서 서버가 이미
    닫은 연결을 쓰면 net/http 가 재시도하지 않아 502 가 됩니다. 새로 맺을 때는 클라이언트와 같은 HTTP 버전을 제안합니다(`upstreamALPN`).
    아무에게도 넘기지 않은 연결은 클라이언트 연결이 끝날 때 닫습니다.
  - 업스트림에 실패하면, HTTP ALPN 을 제안했거나 ALPN 이 없는 클라이언트와는 핸드셰이크를 마치고 첫 요청에 그 오류를 돌려줍니다
    (정책 판정 뒤 `WriteUpstreamError` 사유 페이지). 앱 전용 ALPN 만 제안했다면 핸드셰이크를 실패시킵니다(PRD §8.3).
- **업스트림 핸드셰이크**(`handshakeUpstream`, 선행 핸드셰이크·Transport·WebSocket 이 공유): 버전 하한은 `upstream_tls.min_version`
  (기본 1.2). 먼저 `ModernCipherSuites`(Go 안전 목록, go.mod 버전의 기본값에 기대지 않음)로 맺고, 서버가 버전·스위트 비호환으로 거절하거나
  핸드셰이크 중 끊으면 레거시 스위트·TLS 1.2 이하(하한은 그대로)로 한 번 더 시도해 성공한 목적지를 6시간 기억합니다. TLS 1.2 미만으로
  맺었는데 서버가 h2 를 고르면(HTTP/2 는 1.2 이상 전용) h2 를 빼고 다시 맺습니다. 서버가 클라이언트
  인증서를 요청해 실패한 경우는 스위트와 무관하므로 재시도하지 않습니다. 레거시로도 안 되면 `IncompatibleUpstreamError` → 통과 학습 + 사유
  페이지. Transport 는 돌려받은 `*tls.Conn` 의 ALPN 이 h2 면 HTTP/2 를 그대로 씁니다.
- **업스트림 TLS 검증**(`upstreamTLSConfig`/`policy.VerifyUpstream`): 실제 서버 인증서를 시스템 루트 + `upstream_tls.ca_file` 로
  SNI(없으면 목적지 IP) 이름까지 검증합니다. `upstream_tls.insecure`(전역) 또는 `insecure_hosts`(호스트별) 에 해당하면
  건너뜁니다. 검증 실패는 `UpstreamCertError` 로 감싸 **사유를 담은 502 페이지**(`WriteUpstreamError`)로 돌려줍니다.
- **MITM 불가 TLS 자동 통과**(`auto_bypass`, `httpproxy` 의 학습 캐시, PRD §7.2): **(피어, SNI)** 를 1시간 통과 대상으로 학습하고
  다음 연결부터 디스패처가 passthrough 합니다(`AutoBypassed(src, dst, sni)`). 피어는 `audit.PeerOf` 의 공개키(모르면 클라이언트 IP), SNI 가
  없으면 목적지 IP 입니다. 지금 연결은 이미 프록시 인증서를 내민 뒤라 되돌릴 수 없습니다. 원인:
  - 클라이언트의 인증서 거부 경고(`learnClientRejection`). 그 피어가 `trustWindow`(24시간) 안에 프록시 인증서로 핸드셰이크를 마친 적이
    있을 때만 학습합니다(`noteClientTrust`). 신뢰 기록이 없으면 CA 미설치로 보고 학습하지 않으며 `cert-rejected` 로 남깁니다.
  - 업스트림의 CertificateRequest(mTLS).
  - **`ech_required` 경고**. ECH 를 쓰는 클라이언트는 ECH 를 받아들이지 않는 프록시와 핸드셰이크를 **마친 뒤**(Finished 다음) 이 경고를
    보내므로, `Handshake()` 오류가 아니라 이후의 읽기를 지켜봐야 합니다(`echWatch`). 키는 바깥 SNI 입니다. ECH 확장이 있다는 것만으로는
    학습하지 않습니다(GREASE).
  - 맺을 수 없는 업스트림 TLS(`IncompatibleUpstreamError`).

  HTTP 규칙이 걸릴 수 있는 호스트(`HTTPRulesMayMatch`)는 학습 결과를 적용하지 않고, SIGHUP 리로드는 학습 테이블을 비웁니다(`ResetAutoBypass`).
- **클라이언트 레그의 TLS 하한은 1.0**(레거시 클라이언트도 가로챔)이나, 1.2 미만만 지원하면 h2 를 뺍니다(h2 는 1.2+ 필수; h2-over-1.1 은 깨짐).
- 종단 후 평문을 분류합니다(HTTP 면 `ServeSniffed`). 클라이언트가 침묵하면 먼저 맺은 업스트림과 `FirstSpeaker` 로 기다리므로
  IMAPS 처럼 서버가 먼저 말하는 앱이 교착되지 않고, 늦게 보낸 HTTP 도 해석됩니다. HTTP 가 아니면 재암호화 중계하면서 각 방향의 평문 선행 바이트를
  **샘플링 로깅**(`relayOpaqueTLS`/`observeSplice`)합니다.
- Root CA(`ca.crt`/`ca.key`)는 `--ca-dir` 에 영속화. 클라이언트가 이 CA 를 신뢰하면 경고 없음.

### 6.2 HTTP/1.1 · h2 · h2c · SSE · WebSocket (`httpproxy`)
- 평문 경로는 `http.Server` 핸들러를 **`h2c.NewHandler` 로 래핑**해 HTTP/1.1 + h2c(prior-knowledge)
  + `Upgrade: h2c` 를 한 연결에서 처리. ALPN 으로 h2 가 협상되면 `http2.Server.ServeConn` 직접 사용.
- **h2c 업스트림**(`h2cRoundTripper`): 평문 HTTP/2 는 협상 수단이 없어 연결당 한 번 preface 로 프로브합니다. h2c 를 지원하면 그대로 h2c,
  아니면 HTTP/1.1. `Upgrade: h2c` 를 실은 첫 요청은 HTTP/1.1 형태로 넘어오므로 `normalizeH2CUpgrade` 로 HTTP/2 요청으로 바꿉니다.
- **CONNECT**(`serveConnect`): 터널 바이트는 본문이 아니라 ReverseProxy 로 나를 수 없습니다. 정책 검사 후 연결을 하이재킹해 업스트림 프록시로 splice 합니다.
- 코어는 `httputil.ReverseProxy`:
  - Host 를 신뢰해 DNS 조회하지 않고, 항상 **복원한 원 목적지로 다이얼**(`DialContext` 고정). 스푸핑된 Host 로의 오접속 방지.
  - **`Rewrite`(Director 아님)**: Director 를 쓰면 ReverseProxy 가 `X-Forwarded-For` 에 클라이언트(VPN 내부) 주소를 몰래 붙입니다.
    Rewrite 경로는 아무것도 붙이지 않는 대신 들어온 `Forwarded`/`X-Forwarded-*` 와 해석할 수 없는 쿼리 파라미터를 미리 지우므로,
    `pr.In` 에서 그대로 되돌립니다. 투명 프록시는 정책이 정한 것 말고는 요청을 바꾸지 않습니다.
  - **Transport = `auditRT`** 는 **매 요청 `store.Load().Pol` 로 현재 정책을 읽어** 정책/감사/변조를 수행합니다.
    따라서 핫 리로드가 keep-alive·h2 로 열린 연결에도 즉시 반영됩니다(연결 레벨 결정은 accept 시점 스냅샷 유지).
    - `EvalHTTP` → block(403 페이지)/redirect(302) 합성 응답. **Host(`:authority`) 기준**으로 평가합니다. TLS SNI 와 Host 가 다르면
      (`policy.DomainFronted`) `domain-fronting` 경고를 남기고, `http.block_domain_fronting` 이면 `builtin:domain-fronting` 으로 차단합니다.
    - **압축은 원본 그대로**(`encoding.go`, PRD §9.1): `Accept-Encoding` 을 바꾸지 않고 Transport 는 `DisableCompression` 입니다(켜 두면
      스스로 gzip 을 요청해 몰래 풂). gzip·br·zstd 는 로깅용으로만 풉니다: 원본 앞부분을 모아 4KB 만 풀고(`bodySample`; zstd 블록 때문에 원본은
      132KiB 까지), 스트림은 받은 만큼 풀어 새로 풀린 부분을 남깁니다(`encodedTap`). 디코더는 고루틴을 띄우지 않으며 zstd 창은 8MiB 로
      제한합니다. 압축 폭탄은 필요한 만큼만 풀어 막습니다. WebSocket 압축 확장 제안은 계속 제거합니다.
    - `EvalHTTPModify` → 요청/응답 **헤더 set/remove** + **본문 치환**. 유한 본문(Content-Length 존재)은 2MiB 상한까지
      버퍼링해 정확히 치환(정규식 포함), 초과분은 무변조 통과. 인코딩된 본문은 풀어서 치환하고 같은 인코딩으로 다시 압축합니다(`rewriteBody`;
      풀 수 없거나 풀린 크기가 상한을 넘으면 원본). 압축 스트림은 `recodingBody` 가 풀기 → 치환 → 압축 → 플러시를 읽는 쪽에서 끌어가며,
      첫 출력 전에 풀기에 실패하면 원본을 그대로 보냅니다. 업스트림이 중간에 끊긴 오류는 EOF 로 바꾸지 않고 전달합니다.
      **chunked/이벤트스트림은 `streamReplacer` 로 스트리밍 치환**
      (리터럴만, 경계 걸친 매치 처리, 즉시 플러시)하여 버퍼링 지연 없이 SSE 까지 변조 가능. **본문 없는 응답(HEAD·1xx·204·304)은 미변경**.
    - `Alt-Svc` 제거(`block_for_fallback` 모드일 때) — 클라이언트의 h3 전환 차단.
    - URL·메서드·헤더·상태·본문 앞부분(4KB)을 JSON 감사 로깅. 헤더는 양 끝이 보낸 그대로(`reqHeaders` 는 `proxyHandler` 가 요청 컨텍스트에
      담아 둔 클라이언트 원본, `respHeaders` 는 업스트림 원본, 이름 순) 남기고, 프록시가 바꾼 끝-대-끝 헤더는 `reqHeadersChanged`·
      `respHeadersChanged` 로 따로 남깁니다(hop-by-hop 제외). 모든 이벤트에 `src`(클라이언트 주소). 민감 헤더는 이름으로,
      경로 쿼리·본문·샘플은 `redactCreds`(폼/JSON/쿼리 자격증명)로 마스킹.
- **WebSocket over HTTP/2**(RFC 8441, `wsh2.go`): `main()` 의 `EnableExtendedConnect` 가 `GODEBUG=http2xconnect=1` 로 한 번 re-exec 해
  h2 서버가 `SETTINGS_ENABLE_CONNECT_PROTOCOL` 을 광고하게 합니다(x/net 은 기본으로 끄고 init 에서 env 를 읽음; PID 는 그대로). 테스트는
  `TestMain` 이 같은 일을 합니다. Extended CONNECT 는 HTTP/1.1 Upgrade 형태(GET)로 바꿔 같은 `auditRT` 에 넘기므로 `websocket` 규칙·차단·
  헤더 변조·프레임 로깅이 HTTP/1.1 과 같습니다(로그에 `extendedConnect:true`). 업스트림은 `websocketUpstream` 이 새 연결로 맺습니다:
  업스트림이 h2 면 x/net 클라이언트로 Extended CONNECT 를 보내고, 서버가 광고하지 않으면 HTTP/1.1 Upgrade 로 바꿉니다. 응답은 어느 쪽이든
  101 형태로 돌려주고 클라이언트에게는 200 으로 보냅니다. **x/net v0.33 클라이언트는 `:protocol` 을 일반 헤더 뒤에 보내기도 해(맵 순서) 서버가
  거절하므로 v0.35 이상이 필요합니다.**
  - `FlushInterval=-1` 로 SSE 즉시 플러시, 101 응답은 본문을 `wsTap` 으로 감싸 프레임을 읽기만 합니다(하이재킹 유지).
    SSE 에 변조 규칙이 없으면 `sseTap`, 있으면 `streamReplacer` 가 읽는 대로 로깅합니다. 둘 다 상한이 있고 중계는 이들에 의존하지 않습니다.

### 6.3 MySQL (`mysqlproxy`)
- 디스패처가 연결한 서버 conn 을 받습니다(탐지에 쓴 greeting 은 재생). 서버 greeting → 클라이언트 핸드셰이크 응답 순으로 릴레이.
  greeting 에서 `CLIENT_COMPRESS`·`ZSTD` 를 지워 압축을 협상하지 못하게 합니다(파싱 불가 + 감사 누락 방지).
- `CLIENT_SSL` 이면 **양 레그를 각각 MITM**(클라이언트엔 발급 인증서로 `tls.Server`, 서버엔 `tls.Client`) 후 실제 핸드셰이크를 TLS 위에서 재독출.
  서버 레그는 호스트 이름을 검증할 수 없으므로(프로토콜에 이름이 없고 자동 생성 인증서에 IP 가 없음) 기본은 인증서 지문을 로깅하고,
  `mysql.upstream_ca_file` 을 지정하면 체인만 검증합니다. `upstream_tls.insecure` 와 무관합니다. 클라이언트 레그는 HTTPS 와 같은 leaf·호환
  스위트를 씁니다. 서버 레그의 버전 하한은 HTTPS 와 같은 `upstream_tls.min_version` 입니다.
  - **통과 판단은 프록시가 TLS 를 시작하기 전에** 합니다. 클라이언트는 이 연결의 greeting 에 든 scramble 로 인증하므로, 프록시가 서버
    연결에서 TLS 를 한 번 시도하면 통과로 되돌릴 수 없습니다(다시 연결하면 scramble 이 달라짐). SSLRequest 를 서버에 넘긴 직후
    ClientHello 를 미리 읽고(`PeekHello`), ECDSA·RSA leaf 를 모두 쓸 수 없는 클라이언트, 그리고 **업스트림 TLS 조건을 맞출 수 없는 서버**를
    `Splice` 로 통과시킵니다. 서버 쪽은 `tlsprobe.go` 가 별도 연결(greeting → SSLRequest → TLS 핸드셰이크, 자격증명 없음, 5초)로
    확인하며, 확정 결과만 (서버, 하한)별로 1시간 기억합니다(SSH `CheckUpstream` 과 같은 방식). `mysql` 차단 규칙이 걸릴 수 있는
    서버(`MySQLRulesMayMatch`)는 통과시키지 않으므로 확인도 하지 않습니다.
  - 그다음 **서버와 먼저** TLS 를 맺습니다. 실패하면 클라이언트와 TLS 를 마친 뒤 핸드셰이크 응답을 읽고 사유를 담은 ERR(1105)로
    끝냅니다(`refuseUpstreamTLS`, `block`/`builtin:mysql-upstream-tls`). 비호환 실패는 결과 표에도 남겨 다음 연결의 판단에 씁니다.
  - 서버 레그는 SSLRequest 뒤라 다시 연결해 재시도할 수 없으므로 호환 스위트를 처음부터 허용합니다
    (Go 클라이언트는 자기 선호 순서로 제안하므로 최신 서버는 최신 스위트를 고름).
- **길이 정수는 uint64 그대로 비교합니다.** 길이 인코딩 값(lenenc, 최대 2^64-1)을 `int` 로 먼저 바꾸면 2^63 이상이 음수가 되어 경계 검사를
  통과하고 슬라이싱에서 panic 이 납니다(인증 전 `parseHandshakeResponse`, `COM_STMT_EXECUTE` 문자열 파라미터에서 실제로 있었음).
  `val > uint64(len(b)-adv)` 로 먼저 거르고 나서 변환합니다. 이 파서들은 `FuzzDecoders`·`FuzzHandshakeResponse`·`FuzzGreeting` 로 퍼징합니다.
- 인증 구간은 **바이트 단위 양방향 릴레이** — `mysql_native_password` 와 `caching_sha2_password`
  (fast-auth 및 RSA 공개키 교환 full-auth 포함)를 모두 투명 통과. 로그의 인증 플러그인은 greeting·핸드셰이크 응답·AuthSwitchRequest 에서
  읽습니다(인증 데이터는 해석·기록하지 않음).
- **결과 감사**(`result.go`): 클라이언트 고루틴이 `COM_QUERY`·`STMT_PREPARE/EXECUTE/FETCH` 를 보내기 전에 `resultTracker.begin` 하고,
  서버 고루틴이 응답을 **클라이언트에게 넘기기 전에** `observe` 합니다(넘긴 뒤면 다음 명령이 추적 대상을 바꿀 수 있음). OK/ERR/결과 집합,
  `CLIENT_DEPRECATE_EOF`, 다중 결과, 커서, 16MiB 를 넘는 행, LOCAL INFILE 을 다루며 모델 밖의 응답은 기록만 포기합니다. 로그 전용이라
  릴레이 바이트는 바꾸지 않습니다. `query_id` 로 쿼리 레코드와 잇습니다(`FuzzResultTracker`).
- 커맨드 구간: `COM_QUERY`/`COM_STMT_PREPARE` 쿼리를 감사(자격증명 redaction)·차단(ERR 1148/42000)·
  변조(재작성 후 패킷 재구성). 차단 시 걸린 규칙·걸린 부분·크기(`rule_id`·`pattern`·`match`·`sqlBytes`)를 로깅합니다. MySQL 8 클라이언트는
  `COM_QUERY` 앞에 query attributes 블록을 붙이므로 `splitQuery` 로 분리합니다(안 그러면 `^` 앵커 규칙이 무력화되고 로그가 오염됨).
  `COM_STMT_EXECUTE` 는 PREPARE_OK 에서 얻은 파라미터 수로 **바인딩 값을 디코딩**합니다 — 타입은 new-params-bound 인라인,
  **이전 실행에서 기억한 타입을 재사용**하는 반복 실행, query attributes 형식까지 (`stmtTable` 이 stmt 별 타입 보관), 전 구간
  bounds-check, 로깅 전용.
- **다중 패킷 명령**(`assembleQuery`): MySQL 명령은 16 MiB(`maxPacketPayload`)를 넘으면 여러 패킷으로 쪼개지고 명령 바이트는 첫
  패킷에만 있습니다. 쿼리 전체를 `mysql.max_query_bytes`(기본 64 MiB)까지 모아서 검사합니다(첫 패킷만 보면 패딩 뒤 문장이 감사·차단을
  빠져나감). 상한을 넘으면 메모리에 다 담지 않고 읽는 족족 서버로 흘려보내며(`flushRaw` 로 원래 패킷 경계·시퀀스 재현) `inspected:false`
  로 로깅합니다 — 서버라면 받아들였을 쿼리를 끊지 않는 가용성 우선. **시퀀스 ≠ 0 인 클라이언트 패킷은 명령이 아니라 진행 중인 교환의
  일부**(16 MiB 초과 명령의 연속 패킷, `COM_CHANGE_USER` 인증 응답 등)이므로 해석하지 않고 그대로 넘깁니다. 그렇지 않으면 데이터
  바이트 `0x01` 이 COM_QUIT 으로 오인됩니다. `COM_CHANGE_USER` 는 이후 감사를 새 계정에 귀속합니다.
- 연결 거부(ACL)는 핸드셰이크 대신 **ERR(1045) 패킷**으로 응답 → DataGrip 등에서 깔끔한 메시지. 아직 능력치를 협상하기 전이므로 SQLSTATE 블록은 넣지 않습니다.

### 6.4 SSH (`sshproxy`)
- **고정 Ed25519 host key**(`HostSigner`): `ssh_host_seed`(32바이트, 0600)에 영속화합니다. 파일이 손상되면 새로 만들지 않고 오류를 냅니다
  (모든 클라이언트가 키 불일치로 접속을 끊게 되므로). fingerprint 는 `ctl info`·`run.sh`·CA 안내 페이지에 공개합니다.
- **업스트림 TOFU**(`trustUpstreamKey`, `ssh_known_upstreams.json`): 목적지별로 처음 본 서버 키를 기록하고, 다르면 `upstream-hostkey-changed`
  를 남깁니다. `ssh.block_on_host_key_change` 면 `HostKeyCallback` 이 비밀번호를 보내기 전에 거절하고, 캐시한 확인 결과를 버려
  다음 연결부터는 디스패처가 사유 메시지로 거부합니다. 기록은 덮어쓰지 않으며 운영자가 지웁니다. 가득 차면 새 항목을 추가하지 않습니다.

  이 키로 클라이언트 SSH 를 종단하고, `PasswordCallback`/`KeyboardInteractiveCallback`
  에서 캡처한 자격증명으로 **업스트림에 재인증**(password + keyboard-interactive 동시 시도). `PublicKeyCallback` 은 감사 후 거절해 패스워드로 폴백 유도.
- **MITM 가능 여부 사전 확인**(`CheckUpstream`, 디스패처가 호스트 키를 내밀기 전에 호출): 실제 서버와 SSH 핸드셰이크를 하고 `root` 의
  `none` 인증으로 받는 방식을 알아냅니다. password/keyboard-interactive 콜백이 불리는 순간 끊으므로 자격증명은 보내지 않습니다.
  비밀번호 계열을 받지 않거나(공개키 전용, 예: GitHub) 공통 알고리즘이 없으면 MITM 이 성공할 수 없으므로 passthrough 하고
  (`ssh.block_uninspectable` 이면 메시지로 거부) 서버 식별 정보를 감사합니다. 확정 결과는 서버별 1시간 캐시, 일시적 실패는 캐시하지 않고
  평소처럼 MITM 합니다.
- 채널 중계: `session`(exec/shell/pty/env/subsystem), `direct-tcpip`(로컬 포워딩),
  `forwarded-tcpip`/`tcpip-forward`(원격 포워딩)를 양방향 splice. 서버가 되돌려 여는 `x11`(`-X`)·`auth-agent@openssh.com`(`-A`)
  채널도 등록해 릴레이합니다. 등록하지 않으면 x/crypto 가 "unknown channel type" 으로 거절해, 요청은 승인됐는데 기능이 조용히 실패합니다.
  에이전트·X11 포워딩은 `channel: [agent]`/`[x11]` 규칙으로 거부할 수 있습니다 — 요청 단계(`x11-req`/`auth-agent-req`)와
  서버가 되돌려 여는 채널(`reverseChannelVerdict`) 양쪽에서 현재 정책을 확인하고, 요청을 실패시키며 사유를 stderr 로 알립니다.
- 모든 SSH 이벤트는 `peer`(src·dst·user) 키를 같은 순서로 답니다. `session-open` 에는 클라이언트·서버 식별 문자열을 남깁니다.
- `no-more-sessions@openssh.com` 은 **업스트림에 전달하지 않습니다.** 전역 요청과 채널 열기는 별도 큐로 도착하므로 전달하면 채널 열기를 앞지를 수 있고,
  그러면 sshd 가 "Possible attack" 으로 연결을 끊습니다.
- 세션 종료 순서: sshd 는 출력 → EOF → exit-status → Close 순으로 보냅니다. EOF 만으로 닫으면 큐에 남은 출력과 종료 코드를 잃으므로,
  **서버가 Close 하고 출력이 모두 전달된 뒤** 클라이언트 채널을 닫습니다. 진행 중인 요청 응답도 먼저 전달합니다(`reqMu`).
  stdout·stderr 는 함께 EOF 가 되므로 둘 다 끝난 뒤 EOF 를 보냅니다. 일반 채널도 half-close 를 유지합니다(`spliceChannels`).
- 감사/차단/변조: `exec` 명령 차단/재작성(+ 로그 시 인라인 자격증명 마스킹 `RedactCommand` —
  `mysql -p…`/`PGPASSWORD=…`/`--password …` 등), 채널 단위 차단(shell·subsystem·로컬/원격 포워딩과 목적지), `env` 값 redaction,
  **SFTP 서브시스템 스니퍼**가 open/remove/rename(`posix-rename@openssh.com` 포함)/mkdir 등 파일 연산을 파싱(open 은 pflags 로
  `access` read/write 를 남겨 다운로드와 업로드를 구분). **전송량**은 요청(전달하기 전에 기록)과 서버 응답(`sessionOutput` 이 보여 줌)을
  맞춰 핸들별로 더합니다: read 는 DATA 응답의 길이, write 는 성공 STATUS 를 받은 요청의 길이. close 응답이나 세션 종료 때 `ssh-sftp`/`close`
  한 번을 남깁니다. 패킷은 앞부분만 모으고 데이터는 건너뛰며(`sftpFramer`), 핸들·대기 요청 표에는 상한이 있습니다. 차단은 채널에 메시지 +
  `exit-status` 로 정리(PuTTY 등 오류 없이 메시지 노출).
- **대화형 입력 감사**(`shellGuard`, best-effort): 터미널이 있으면 Enter 전까지의 키 입력을 모으고, 완성·히스토리·커서 키를 쓴 줄은 서버 에코를 작은 터미널
  모델(`termLine`)로 재구성해 판단합니다. 일치하면 줄을 지우고(`Ctrl-E Ctrl-U`) 메시지를 보여 줍니다. 에코되지 않은 입력은 비밀번호로 보고 마스킹하며, 전체 화면 프로그램
  (대체 화면) 안에서는 동작하지 않습니다. 터미널이 없으면 줄 단위입니다. `exec` 의 stdin 은 바이너리일 수 있어 터미널이 없으면 건드리지 않습니다.
- SFTP 차단(`sftpBlocker`): 요청을 거절하면 클라이언트가 설명 없이 치명적 오류로 끝나므로, 버전 협상과 경로 정규화만 허용하고 나머지 연산을 메시지와 함께 거부합니다.
- 차단 응답(PRD §10.2): 세션 전체를 거부하는 `ssh` 규칙(채널 조건 없음)은 인증 콜백에서 `ssh.BannerError` 를 돌려 사용자마다 한 번
  `SSH_MSG_USERAUTH_BANNER` 로 사유를 보내고 인증을 실패시킵니다(업스트림 미접속, 이후 비밀번호는 버림). 연결 거부(ACL·호스트 키 변경·MITM
  불가 서버, `RejectConn`)는 `BannerCallback` 으로 사유를 보내고 남은 방식으로 `publickey` 만 알려 비밀번호를 묻지 않게 합니다. 채널 open
  (`direct-tcpip`·되돌려 여는 채널)은 `OPEN_FAILURE`(administratively prohibited), `tcpip-forward` 는 `REQUEST_FAILURE`, session 위의
  shell·exec 는 stderr 메시지 + `exit-status` 1(`writeRefusal`), sftp 는 위의 `sftpBlocker` 입니다.

### 6.5 HTTP/3 / QUIC (`quicproxy`, 선택)
- `quic_mode: inspect` 에서만 활성. UDP/443 을 `:8889` 로 REDIRECT(conntrack 가 응답을 역변환).
- `http3.Server` + `GetConfigForClient` 로 SNI 별 인증서 발급 종단, `httputil.ReverseProxy`(`Rewrite`) +
  `http3.Transport` 로 업스트림을 **요청 authority 기준** h3 다이얼(포트 누락 시 `:443` 보정). authority 를 해석한 주소가 이 리스너
  자신(로컬 주소의 같은 포트)이면 다이얼을 거절합니다(자기 자신으로의 재귀 방지). 업스트림 인증서는 TCP 경로와 같은
  `policy.VerifyUpstream` 으로 검증합니다.
- **감사·정책은 TCP 경로와 같은 엔진**(`httpproxy.NewAuditTransport`)을 씁니다. 그래서 헤더·본문 샘플 로깅, 자격증명 마스킹,
  `block`/`redirect`/변조, 압축 처리와 SNI≠Host 검사가 h1/h2 와 동일합니다. h3 전용으로는 연결 레벨 ACL(`aclRT`, authority·SNI 기준)을
  앞에 둡니다. 업스트림 다이얼에는 내부망 보호도 적용합니다. 클라이언트가 authority 에 내부 주소를 적어 프록시를 통해
  내부망에 닿을 수 있기 때문입니다. 차단은 HTML 차단 페이지로 응답합니다.
- 기본값 `block_for_fallback`(REJECT + Alt-Svc 제거)·`passthrough` 와 3-way 선택. 기본이 block_for_fallback 이라 미검증 inspect
  경로가 `run.sh` 안정성에 영향을 주지 않음.

### 6.6 Passthrough (`transparent.Passthrough`)
- 미지원/미탐지 트래픽은 원 목적지로 다이얼해 **무변조 양방향 splice**. half-close 전파로 EOF 기반
  프로토콜도 정상 동작. 가용성 최우선 원칙의 안전망.

### 6.7 TCP 외 트래픽 (`nontcp`)
- UDP·ICMP 등은 프록시를 거치지 않고 커널이 포워딩합니다. `wg0` 에 AF_PACKET 소켓을 열고, 커널 BPF 필터로 TCP 를 버려(전체 터널의 대부분) 헤더 128바이트만 읽습니다.
  서버에 IPv6 출구가 없으면(`--ipv6-egress=false`) 필터가 IPv6 TCP 는 남깁니다. 그 v6 는 프록시를 거치지 않고 첫 SYN 에서 커널이 거부하므로,
  여기서 감사하지 않으면 기록이 남지 않습니다. 이 모드에서는 모든 v6 흐름을 `blocked` 로 기록합니다.
- `Tracker` 가 패킷을 흐름으로 묶어 `flow-open`/`flow-close` 를 기록합니다(로그 양이 데이터 양에 비례하지 않게). 흐름 테이블은 65536개로 제한합니다.
- 차단: 정책의 `any`/`udp` 연결 규칙에서 `VPN_ACL` 체인을 생성합니다(순서 유지, 허용은 RETURN). 포트가 있는 규칙은 UDP, 포트 없는 규칙은
  TCP 외 전부(`udp` 규칙은 UDP)에 적용하고 ICMP admin-prohibited 로 응답합니다. `tls`·`tcp`·monitor 규칙은 제외합니다. 내부망 보호는 `VPN_GUARD` 입니다.
- 흐름 판정(`nonTCPJudge`)은 방화벽과 같은 순서(IPv6 출구 → 가드 → ACL → QUIC)로 `action`·`rule_id` 를 정합니다. 169.254/16 을 목적지로 한
  시도는 링크 로컬 제어 트래픽이 아니라 메타데이터 접근이므로 기록합니다.
- 관찰 전용이라 소켓이 실패해도 포워딩에는 영향이 없습니다(로그만 잃음).

---

## 7. 정책 엔진 (`policy`, `config`)

- 설정은 `proxy.yaml`(동작)과 `policy.yaml`(규칙)입니다. `config.Load` 가 **모르는 키를 오류로 처리**하며 읽고 노드 트리에서 줄 번호를 모아
  `파일:줄: 경로: 사유` 형태의 오류를 만듭니다. env 오버라이드는 `PROXY_UPSTREAM_INSECURE`, `QUIC_MODE`/`BLOCK_QUIC` 입니다.
  `version` 이 없는 정책 파일(빈 파일·잘린 파일)은 "모두 허용"으로 읽지 않고 거부합니다.
- `policy.Compile` 은 불변 `Policy` 를 만들며 검증합니다: 키가 프로토콜에 맞는지, 매처 없는 규칙, 빈 목록, 범위 밖 값, 정규식,
  중복 id·중복 매처, **가려진 규칙**(`covers`: 앞의 enforce 규칙이 뒤 규칙의 대상을 모두 포함). 정규식 포함 관계는 판단하지 않으므로
  거부한 규칙은 정말로 도달할 수 없습니다. `command_regex` 규칙은 셸 입력 줄에도 적용되므로 채널 규칙에는 가려지지 않습니다.
  `mysql` 규칙이 DB 도구의 초기화 쿼리에 걸리면 `Warnings` 로 알립니다.
- **평가**(`rules.go`): 평가 시점별로(연결 `EvalConn`, HTTP `EvalHTTPRequest`, MySQL `EvalMySQL`, SSH `EvalSSHSession`/`EvalSSHChannel`/
  `EvalSSHLine`) 그 프로토콜의 규칙을 순서대로 보고 처음 일치한 enforce 규칙을 적용합니다. monitor 규칙은 `Verdict.Monitored` 에 담고 평가를
  계속합니다. `Verdict.LogKV` 가 감사의 `action`·`rule_id` 입니다.
  - HTTP 경로는 원문과 정규형(`CanonicalPath`: `\` → `/`, 퍼센트 디코딩 최대 3회, `//`·`.`·`..` 해소) 양쪽에 평가하고, 호스트는 소문자화·포트/끝 점
    제거 후 비교합니다. 정규화는 매칭 전용이며 요청은 그대로 전달합니다. HTTP 규칙은 Host 만 평가합니다(SNI 는 `tls` 연결 규칙과 자동 통과
    제외 판단에 씀).
  - MySQL `query_regex` 는 원문과 `NormalizeSQL` 형태에, `command` 는 정규화한 각 문장의 첫 키워드에 적용합니다.
- **변조**(`modify`): 일치하는 항목을 모두 병합합니다(접근 제어가 아님).
- **대상 선별**(`intercept`, 정책 파일, PRD §6.4): `only`/`bypass`(`bypass` 우선) + `auto_bypass`. 항목은 CIDR·포트·SNI·`protocol`
  (`tls`·`http`·`ssh`·`mysql`, 바이트로 탐지한 값)의 조합입니다. tls 없이 `sni` 를 쓴 항목은 절대 맞지 않으므로 거부합니다. 프로토콜을 모르는
  침묵 흐름은 `MayIntercept` 로 먼저 거르고(목적지만 보는 bypass 는 확정, 프로토콜·SNI 조건이 있는 only 는 "맞을 수 있음") 프로토콜이
  드러난 뒤 `Intercepted` 로 판정합니다. 그래서 침묵하다가 ClientHello 를 보내는 클라이언트도 SNI 규칙으로 선별됩니다. 예전 위치(proxy.yaml)도
  받되 경고하고, 두 곳에 다 있으면 거부합니다. 자동 학습은 (피어, SNI) 단위 1시간이며, HTTP 규칙 대상 호스트에는 적용하지 않고, 리로드 때 비웁니다(§6.1).
- **redaction**: SQL 자격증명·SSH 민감 env·셸 인라인 자격증명을 내장 패턴으로 마스킹.
- **핫 리로드**: `SIGHUP` → `BuildSnapshot` 재컴파일 → 성공 시 `Store.Store` 로 원자 교체하고 `VPN_GUARD`·`VPN_ACL`·로그 설정 갱신,
  실패 시 **기존 정책 유지**(운영 중 실수로 감사가 꺼지지 않음).
- **부팅**: 정책이 잘못되면 차단 규칙 없이 뜨지 않습니다. 마지막으로 검증을 통과한 사본(`<ca-dir>/last-good/`)으로 동작하며, 그것도 없으면 시작을 거부합니다.
- **사전 점검**: `vpnproxy --check [--settings <path>] [--config <path>]`.

---

## 8. 보안 모델 / 신뢰 경계

- **신뢰 가정**: 운영자가 VPN·프록시를 통제하고 클라이언트가 Root CA 를 신뢰. 이 전제가 깨지면
  TLS 종단은 정상적인 인증서 경고를 유발(=설계상 안전).
- **비밀 취급**: WireGuard 키·PSK(`wg-config/peers.json`), Root CA 키, SSH host key, 관리자 비밀번호는 0700/0600 으로 `./wg-config` 에,
  피어 설정·QR 은 `./clients` 에 둡니다. 모두 `.gitignore`·`.dockerignore` 대상이며 docker 로그·관리 화면에는 개인키가 나오지 않습니다.
  터미널 QR 은 `run.sh` 가 터미널에만 출력합니다. 출력 파일의 소유자는 `run.sh` 를 실행한 사용자(`HOST_UID`)입니다.
- **터널 안 접근 통제**: 모든 VPN 사용자가 감사 대상이므로 관리 화면은 터널 접근만으로 열리지 않습니다. 관리자 피어(출발지 터널 주소는
  cryptokey routing 으로 위조 불가) + 비밀번호 + `Host` 검사(DNS 리바인딩) + 실패 잠금을 적용합니다. 화면은 읽기 전용입니다.
- **업스트림 검증**: HTTPS·비-HTTP TLS 는 기본적으로 실제 서버 인증서를 이름까지 검증합니다. 사내 CA 는 `upstream_tls.ca_file`,
  특정 내부 호스트만 예외는 `insecure_hosts`, 자체서명 데모 전체는 `insecure`(`PROXY_UPSTREAM_INSECURE=1`, 켜면 기동 로그 경고).
  MySQL 은 호스트 이름 검증이 불가능해 지문을 기록하거나 `mysql.upstream_ca_file` 로 체인을 검증합니다. SSH 는 업스트림 키를 TOFU 로 확인합니다.
- **공개키 SSH / QUIC 마이그레이션 등** 원리상 MITM 불가하거나 범위 밖인 경우는 **가용성을 깨지 않는
  방향**(폴백/passthrough/clean-fail)으로 처리. 공개키 전용 SSH 서버는 MITM 하면 접속 자체가 불가능하므로 기본은 passthrough 이고,
  L7 감사가 필수인 환경은 `ssh.block_uninspectable` 로 거부합니다.
- **자기 자신으로의 접속**: 프록시의 리스너(`:8888`, h3 `:8889`)를 목적지로 한 흐름은 거부합니다. 투명 프록시가 원 목적지로 다시
  다이얼하는 구조라, 막지 않으면 VPN 사용자 한 명이 연결 하나로 프록시 전체를 마비시킬 수 있습니다.
- 감사 로그는 민감정보(인증 헤더·쿠키·SQL 자격증명·SSH 민감 env·셸 인라인 자격증명·에코되지 않은 입력)를 마스킹. 본문은 텍스트 계열만 상한
  샘플링.

---

## 9. 확장 가이드

**새 TCP 프로토콜 추가**
1. `internal/<proto>proxy/` 에 `Handle(client net.Conn, dst netip.AddrPort, …)` 핸들러 작성.
2. client-first 면 `detect.Classify` 에 시그니처를 추가(부분 입력에는 `NeedMore` 반환) 하고 `serveClientFirst` 에 분기를, server-first 면
   `detect.LooksMySQLGreeting` 같은 판별 함수를 추가하고 `serveSilent` 에 분기를 넣습니다. 클라이언트가 항상 기다리는 프로토콜은 `policy` 에 포트
   힌트(예: `MySQLPort`)를 두어 대기 시간을 없앱니다.
3. 정책 축이 필요하면 `config` 에 필드, `policy.Compile`/평가 메서드 추가.
4. 모든 관찰 지점에서 `audit.Log(proto, event, kv…)` 로 구조화 로깅.

**가용성 불변식**: 어떤 변경도 미지원/실패 경로를 passthrough 또는 clean-fail 로 끝내야 하며, 파싱
실패가 트래픽을 망가뜨려선 안 됩니다(예: MySQL stmt 디코딩은 로깅 전용·bounds-check).

---

## 10. 설계 판단 요약

| 판단 | 이유 |
|------|------|
| 유저스페이스 `wireguard-go` | 커널 모듈 의존 제거 → 어떤 Linux/Docker 에서도 재현(`/dev/net/tun`+`NET_ADMIN`). |
| `iptables REDIRECT` + `SO_ORIGINAL_DST` | 클라이언트 설정 변경 없이 원 목적지 보존형 투명 인터셉트. |
| 형식 기반 분류 + 먼저 말하는 쪽 판별 | 포트와 무관하게 식별, server-first 교착 방지, 시간 끌기로 감사 회피 불가, 유사 프로토콜 오탐 방지. |
| 불변 스냅샷 + atomic 교체 | 락 없는 핫 리로드, 진행 중 연결 일관성. |
| 비-HTTP TLS opaque relay | 감청 구조 유지하되 미지원 앱 파싱 생략으로 가용성 확보. |
| QUIC 기본 block_for_fallback | 완전 종단 MITM 의 인프라 리스크를 피하면서 트래픽을 감청 가능한 경로로 유도. inspect 는 opt-in(PRD §14.2 미결). |
| 압축은 원본 전달, 로깅·변조 때만 디코딩 | PRD §9.1. 요청을 바꾸지 않고 터널 구간도 압축을 유지. 대가는 br·zstd 의존성(`andybalholm/brotli`, `klauspost/compress`). |
| ALPN 은 업스트림 선행 핸드셰이크로 결정 | PRD §8.2. 양쪽 HTTP 버전이 같음(h2 클라이언트·h1 서버 불일치로 WebSocket 등이 깨지지 않음). |
| 패킷 소켓 + 방화벽(비 TCP) | 커널 모듈(TPROXY·NFQUEUE) 의존 없이 동작하고, 실패해도 포워딩에 영향 없음. |
| 모르는 필드 거절 + last-known-good | 오타가 조용히 전체 차단이나 규칙 해제로 이어지지 않게 함. |
| IPv6 는 항상 터널로, 출구가 없으면 즉시 거부 | `::/0` 을 빼면 v6 가 감사 밖으로 새고, v6 를 종단하면 브라우저가 멈춤. SYN 단계 거부는 둘 다 피함. |
| 자기 자신을 목적지로 한 흐름 거부 | 원 목적지로 다시 다이얼하는 구조상, 막지 않으면 연결 하나가 무한 재귀로 프록시 전체를 마비시킴. |
| SSH 는 호스트 키 전에 MITM 가능 여부 확인 | 내민 뒤에는 passthrough 로 되돌릴 수 없음. 공개키 전용 서버를 MITM 하면 접속 자체가 불가능. |
| ReverseProxy 는 `Rewrite` | `Director` 는 `X-Forwarded-For` 를 몰래 붙여 VPN 내부 주소를 노출하고 요청을 정책 밖에서 바꿈. |
| 차단 응답은 탐지한 프로토콜의 형식으로 | HTTP 가 아닌 클라이언트에 HTTP 403 은 깨진 데이터일 뿐. 서버-우선 텍스트 프로토콜은 거부 인사말, 나머지는 RST. |
| MITM 불가 TLS 자동 통과(autoBypass) | 피닝·mTLS 앱을 수동 등록 없이도 살리되, HTTP 규칙 대상 호스트는 제외해 정책 회피를 막음. |
| 자동 통과는 (피어, SNI) 1시간, 인증서 거부는 CA 신뢰 확인 후 | PRD §7.2. CA 미설치 기기 하나가 감청을 끄던 문제 방지. CA 미설치는 오류로 드러나야 설치로 이어짐. |
| 내부망 보호는 TCP(디스패처)와 UDP·ICMP(방화벽) 양쪽, 허용은 RETURN | TCP 는 REDIRECT 되어 FORWARD 를 거치지 않음. RETURN 이라야 허용 대상에도 정책이 적용됨. |
| 접속 설정은 상태 파일 + `ctl provision` | 환경 변수로 두면 값이 바뀔 때 컨테이너가 다시 만들어져 모든 세션이 끊김. |
| monitor 규칙은 평가를 멈추지 않음 | dry-run 규칙을 추가하는 것만으로 아래의 차단 규칙이 꺼지면 안 됨. |
| 대용량 MySQL 쿼리는 무검사 릴레이 | 서버라면 받아들였을 쿼리를 상한 때문에 끊지 않음(가용성). 검사 못 한 사실은 로그로 남김. |
| SSH 호스트 키는 고정 하나 + 업스트림 TOFU | 사용자가 확인할 fingerprint 가 하나(PRD §4.3, 확인 창은 대상 서버마다 처음 한 번). 사라지는 "실제 서버 키 변경" 신호는 프록시가 TOFU 로 경고·차단. |
| 캐시·연결 상한(cert LRU, PROXY_MAX_CONNS, host-key) | 클라이언트가 좌우하는 자원 증가를 막아 메모리·goroutine 을 묶음. |
| 연결 단위 panic 격리 + 파서 퍼징 | 파서 결함 하나(실제로 인증 전 MySQL 길이 오버플로가 있었음)가 모든 사용자의 터널을 끊지 않게 함. |
| 레거시 TLS: ECDSA 불가 클라이언트에는 RSA leaf, 레거시 스위트는 필요한 서버에만 | 암호 스위트를 골라 감사를 피할 수 없게 함(PRD §8.1). RSA 키는 필요할 때만 만듦. 가용성과 최신 상대의 보안 수준을 함께 지킴. |
| 기기별 WireGuard 피어 + 감사의 `peer` | 같은 키 공유는 세션 충돌을 부르고 감사 귀속을 불가능하게 함. |

---

## 11. 테스트 / 한계

- **테스트**: `go test -race ./...` 로 WireGuard 터널 없이 검증합니다. 커밋된 스위트는 `detect.Classify`,
  `policy`(ACL·선별·룰·정규화·변조·리다렉션·포트·설정 실수 거절, 첫 일치·monitor·중복/가려진 규칙·오류 위치·업스트림 신뢰),
  MySQL 패킷/파라미터 디코더와 TLS·압축·query attributes 경로, **다중 패킷 명령 재조립·무검사 릴레이·시퀀스 규칙·프레이밍**,
  SSH(OpenSSH 와 같은 순서로 동작하는 인프로세스 서버로 세션 종료·half-close·차단·입력 감사, MITM 가능 여부 확인·고정 호스트 키·
  업스트림 TOFU·에이전트/X11 릴레이와 차단), `wgpeer`·`dnsproxy`·`netguard`·`portal`, `nontcp`(패킷 파싱·흐름·규칙 생성),
  `transparent`(prefix 재생·먼저 말하는 쪽·ClientHello·half-close·RST·응답 후 닫기·바이트 계수),
  `tlsmitm`(leaf 키·유효기간·SAN·재발급·LRU 상한), httpproxy 경로(변조·압축 보존/재인코딩·압축 폭탄·Alt-Svc·차단페이지·SSE·WebSocket(h1·h2·
  h2c)·h2c·CONNECT·서버-우선 TLS·업스트림 ALPN 반영·전달 헤더 무변경·SNI≠Host·헤더 감사·비-HTTP TLS 차단 응답·업스트림 신뢰·TLS 하한·
  자동 통과(피어·만료·ECH 클라이언트)·레거시 TLS 클라이언트/서버·h2 금지 스위트), `refusal`(거부 인사말),
  `quicproxy`(자기 자신 판별·감사 동등성), `audit`(공통 필드·로테이션), `safe`(panic 격리), `cmd/proxy`(자기 자신 판별·accept 백오프·연결 상한·폐기 세션 종료·ctl)를 다룹니다.
  클라이언트·서버 바이트를 해석하는 파서는 `Fuzz*` 퍼징 대상(시드는 평소 테스트에서 실행, `-fuzz` 로 확장)을 둡니다:
  detect·nontcp·DNS 메시지·policy 매처·MySQL 디코더/핸드셰이크/greeting/결과·SFTP·대화형 입력·WebSocket 프레임·자격증명 마스킹·본문 디코딩.
- **한계**: QUIC 종단 MITM 은 opt-in·best-effort(연결 마이그레이션 등 범위 밖, 업스트림은 authority 다이얼),
  IPv6 외부 egress 는 opt-in 오버레이 + 호스트 v6 지원에 의존, SSH 공개키 MITM 불가(패스워드·keyboard-
  interactive 지원, 공개키 전용 서버는 passthrough, 서버의 인증 방식은 사용자를 알기 전에 `root` 로 물어 `Match User` 서버는 판정이 어긋날 수 있음),
  SSH 대화형 입력 필터는 best-effort, 토큰 중간에서 5초 넘게 멈춘 첫 줄은 passthrough(가용성 우선),
  클라이언트 레그 TLS 하한 1.0(h2 는 1.2+에서만), HTTP 규칙으로 차단할 요청도 업스트림 핸드셰이크는 함, 전송 중 UDP/443 은 block_for_fallback 모드에서 비-QUIC 서비스도 차단, 투명 인터셉트라 닫힌 포트가 열린 듯 보임,
  IPv6 는 항상 터널로 받되 외부 경로가 있을 때만 가로채고 없으면 즉시 거부(클라이언트는 IPv4 로 폴백),
  QUIC 모드는 부팅 시 결정(`QUIC_MODE` 환경변수 → `BLOCK_QUIC` → proxy.yaml `quic_mode` → block_for_fallback); h3 inspect 는 원 IP 미복원으로 IP ACL·bypass 불가(SNI·포트는 적용),
  MySQL 은 `max_query_bytes`(기본 64 MiB) 초과 쿼리를 무검사 릴레이(차단 규칙 미적용, `inspected:false` 로깅),
  SSH 호스트 키가 하나라 서버 구분·키 변경 감지는 프록시의 TOFU 에 의존,
  레거시 스위트는 그것 없이는 맺을 수 없는 업스트림에만 쓰며(순방향 비밀성 없음은 서버의 한계), 피어는 최대 253 개,
  동시 연결은 `PROXY_MAX_CONNS`(기본 8192) 로 상한(초과 시 새 연결 종료).
