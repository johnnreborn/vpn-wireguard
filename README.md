# VPN Audit Proxy

WireGuard 풀터널(Full-Tunnel) VPN으로 유입되는 트래픽을 **투명하게 가로채어**, 관심 있는
프로토콜(HTTP/1.1·HTTP/2·TLS·MySQL·SSH)만 선별해 **평문 수준으로 관찰·변조·차단**하고,
그 외 트래픽은 **무손실 passthrough** 하여 가용성을 보장하는 Go 기반 감사(Audit) 프록시입니다.

전 구간은 운영자가 VPN 서버와 프록시를 모두 통제하고, 클라이언트에는 자체 Root CA를 배포하는
**사내 감사/DLP 게이트웨이** 형태를 전제로 합니다.

> **문서 안내**
> - 실행·정책 설정·프로토콜별 테스트: 이 문서(README.md)
> - 내부 구조·데이터 흐름·설계 판단: [ARCHITECTURE.md](ARCHITECTURE.md)
> - 코드 작업/기여 가이드(빌드·테스트·관례): [CLAUDE.md](CLAUDE.md)

---

## 1. 실행 방법

평가 호스트: Linux, Docker Engine 20.10 이상, Docker Compose v2.

```bash
./run.sh                                     # 로컬/LAN 테스트(Endpoint 자동 탐지)
WG_ENDPOINT=vpn.example.com ./run.sh         # 다른 네트워크에서 접속할 때(공인 IP 또는 DNS 이름)
PEERS=2 ./run.sh                             # 피어 추가(접속 중인 피어의 세션은 끊기지 않음)
./run.sh revoke peer2                        # 피어 폐기
./run.sh reissue peer2                       # 같은 피어에 새 키 발급
```

| 환경 변수 | 기본값 | 의미 |
|---|---|---|
| `PEERS` | 1 | 있어야 하는 피어 수(최대 253). 줄여도 기존 피어는 지우지 않으며, 남은 피어를 `NOTE` 로 알립니다(지우려면 `revoke`) |
| `WG_ENDPOINT` | 자동 탐지 | 클라이언트가 접속할 호스트(포트 제외). IPv6 는 설정에 `[주소]:포트` 로 씁니다 |
| `WG_PORT` | 51820 | UDP 리슨 포트(바꾸면 컨테이너가 다시 만들어집니다) |
| `WG_MTU` | 1420 | 터널 MTU. 언더레이 MTU − 60(IPv4) 또는 − 80(IPv6) 이하(예: 1460 이면 IPv4 Endpoint 는 1400, IPv6 Endpoint 는 1380 이하) |
| `HEALTH_TIMEOUT` | 180 | 헬스체크 대기 시간(초) |
| `FOLLOW_LOGS` | 0 | 1 이면 접속 안내를 출력한 뒤 로그를 이어서 보여 줍니다(Ctrl-C 로 멈춰도 컨테이너는 유지). 0 은 안내 후 종료 코드 0 으로 끝납니다 |

`./run.sh` 는 다음을 수행하며, 어느 단계든 실패하면 원인과 조치 방법을 출력하고 0 이 아닌 코드로 끝납니다.

1. 사전 점검: Docker·Compose 버전, 데몬 접근, `/dev/net/tun`, UDP 포트 충돌(`ss` 확인 뒤 포트를 실제로 열어 봄, `python3` 필요). 탐지한 IP 가 사설 대역이면 NAT 경고
2. `docker compose up -d --build`. 최초 실행 때 서버·피어 키, 피어별 PresharedKey, Root CA, SSH 호스트 키, 관리자 비밀번호를 생성합니다(재실행 때는 유지)
3. 헬스체크(모든 서비스 응답) 대기, 설정 파일 검증과 핫 리로드, 접속 설정(`PEERS`·`WG_ENDPOINT`·`WG_MTU`) 반영
4. 호스트의 UDP `WG_PORT` conntrack 항목 정리(`conntrack` 도구와 root 권한이 없으면 경고와 수동 명령 안내)
5. 피어 설정 경로, 터미널 QR, CA 파일 경로, SSH 호스트 키 fingerprint, 관리 URL, 내부망 허용 목록 출력

**`UDP 51820 포트를 열 수 없습니다` 가 나오는데 `ss` 에는 아무것도 없다면 (WSL2 mirrored 네트워킹):** Windows 의 포트 사용·예약이 WSL 에도
적용됩니다. Hyper-V/WinNAT 은 49152 이상에서 100개 단위 구간을 자동으로 예약하며(재부팅하면 달라질 수 있음), 51820 이 그 안에 들 수 있습니다.
Windows 에서 `netsh int ipv4 show excludedportrange protocol=udp` 로 확인합니다. 해결 방법은 둘 중 하나입니다.

- 예약되지 않은 포트를 씁니다: `WG_PORT=41820 ./run.sh`. 이후 실행에도 같은 값을 지정해야 합니다(`export WG_PORT=41820`).
- 51820 을 관리자 예약으로 먼저 잡아 두면(목록에 `*` 표시) WSL 에서는 열 수 있고 Windows 가 자동으로 가져가지 않습니다. 관리자 PowerShell 에서
  `net stop winnat`, `netsh int ipv4 add excludedportrange protocol=udp startport=51820 numberofports=1 store=persistent`, `net start winnat`
  순서로 실행합니다. (관리자 예약 구간이 WSL 에서 열리는 것은 확인했지만, 이 절차 자체는 시험하지 않았습니다.)

| 산출물 | 용도 |
|------|------|
| `./clients/peerN.conf`, `peerN.png` | 공식 WireGuard 클라이언트에 import 하거나 QR 스캔 (0600, **개인키 포함**) |
| `./clients/admin-password.txt` | 관리 화면 비밀번호 (0600, `ADMIN_PASSWORD` 로 지정 가능) |
| `./certs/proxy-root-ca.crt`, `.cer` | 평가 단말에 **신뢰하는 루트 인증서**로 설치 (PEM, DER) |
| `./logs/audit.log` | 감사 로그(JSON Lines) |
| `./wg-config/` | 비공개 상태: WireGuard 키(`peers.json`), CA 개인키, SSH 호스트 키 |

`clients/`, `certs/`, `logs/`, `wg-config/` 는 `.gitignore` 와 `.dockerignore` 에 있습니다.

> **설정 파일 하나는 기기 하나에서만 쓰세요.** 같은 키를 여러 기기가 쓰면 서버가 Endpoint 를 계속 바꿔 연결이 불안정해지고,
> 감사 로그에서 사용자를 구분할 수 없습니다. 짧은 간격으로 두 주소를 오가면 `config-sharing-suspected` 경고를 남깁니다.

**접속 후**: 브라우저로 `http://10.13.13.1` 을 열면 CA 다운로드, OS 별 설치 안내, SSH 호스트 키 fingerprint 가 있습니다.
관리 화면은 `http://10.13.13.1/admin/` 이며 `admin.peers`(기본 `peer1`)에서 비밀번호로 인증해야 열립니다.
Windows 에서는 WireGuard 터널의 **Block untunneled traffic**(kill switch) 옵션을 켜세요.

**이전 버전에서 올리는 경우**: `wg-config/wg/` 의 서버·피어 키는 이어받아 공개키와 터널 IPv4 주소가 유지되지만,
PresharedKey 와 새 DNS·IPv6 주소가 추가되었으므로 **예전 `wg-config/client*.conf` 로는 접속할 수 없습니다.**
`./clients/peerN.conf` 를 다시 가져오세요(예전 파일은 개인키가 담겨 있으니 삭제하세요). 예전에 접속한 SSH 서버의
`known_hosts` 항목은 한 번 지워야 합니다.

종료: `docker compose down`  ·  실시간 감사 로그: `docker compose logs -f vpn-proxy`

---

## 2. 아키텍처

```
 ┌────────────┐  WireGuard(UDP/51820)   ┌──────────────────────────────────────────┐
 │  공식 WG    │ ───────────────────────▶│              vpn-proxy 컨테이너            │
 │ 클라이언트  │◀─────────────────────── │                                            │
 └────────────┘   full-tunnel 0.0.0.0/0  │  wireguard-go → wg0 (10.13.13.1/24)        │
                                         │        │                                   │
                                         │  iptables PREROUTING -i wg0 -p tcp         │
                                         │        │  REDIRECT --to 8888               │
                                         │        ▼                                   │
                                         │  ┌───────────────────────────────────┐     │
                                         │  │ transparent proxy (:8888)          │     │
                                         │  │  SO_ORIGINAL_DST → 원 목적지 복원   │     │
                                         │  │  프로토콜 탐지 → 핸들러 분기        │     │
                                         │  │   ├ TLS  : SNI 기반 인증서 발급 MITM │    │
                                         │  │   ├ HTTP : h1 / h2 / h2c / SSE / WS  │    │
                                         │  │   ├ MySQL: 핸드셰이크 릴레이+쿼리감사│     │
                                         │  │   ├ SSH  : 패스워드 MITM+채널 감사  │     │
                                         │  │   └ 그 외: passthrough(무변조)      │     │
                                         │  └───────────────┬───────────────────┘     │
                                         │  UDP·ICMP: 패킷 소켓 감사 + VPN_ACL 차단    │
                                         │       MASQUERADE │ (eth0)                   │
                                         └──────────────────┼─────────────────────────┘
                                                            ▼
                                                     실제 서버 / 인터넷
```

터널 안의 서비스와 접근 통제:

- **DNS**(`10.13.13.1:53`, UDP·TCP): 업스트림(`dns.upstreams`)으로 전달하며 질의·응답을 로깅합니다. 응답의 IP→도메인 대응을
  피어별로 TTL 동안 기억해 호스트 식별(TLS SNI → HTTP Host → DNS 대응 → 목적지 IP)에 씁니다. DoH/DoT 는 따로 구분하지 않고 일반 TLS 로 처리하며(인스펙션 대상이면 복호화), 터널 DNS 를 거치지 않으므로 SNI 로 식별합니다.
- **내부망 보호**: 피어 간 직접 통신, VPN 호스트, Docker 내부 네트워크, 사설·링크 로컬 대역, 클라우드 메타데이터를 차단하고
  기록합니다(`rule_id`: `builtin:peer-isolation`, `builtin:vpn-host`, `builtin:internal-network`, `builtin:cloud-metadata`). 예외는
  `10.13.13.1` 의 DNS·웹 페이지와 `internal_network.allow` 에 등록한 대상뿐입니다. **LAN 의 MySQL·SSH 서버를 시험하려면 여기에 등록하세요.**
  피어 간 통신과 메타데이터는 등록해도 열리지 않습니다. **VPN 호스트(LAN 주소, Docker 게이트웨이, 서버 자신의 루프백)는 그 주소 하나만 적은
  항목(`/32`, `/128`)으로만 열립니다.** `192.168.0.0/16` 처럼 대역을 등록하면 그 대역의 다른 서버는 열리지만 호스트는 닫혀 있습니다.
  현재 허용 목록은 `run.sh` 출력에 나오고, 허용 목록으로 열 수 있는 차단 레코드에는 방법이 `hint` 로 남습니다.
  TCP 는 프록시가, UDP·ICMP 는 `VPN_GUARD` 방화벽 체인이 차단합니다.
  단, 컨테이너는 호스트의 LAN·공인 주소를 스스로 알 수 없어 `run.sh` 가 알려 줍니다(Docker 게이트웨이는 스스로 압니다). `run.sh` 를
  한 번도 거치지 않고 compose 로만 띄운 상태에서 대역을 허용하면 그 대역에 있는 호스트 주소가 열립니다. IP 가 바뀌었으면 `run.sh` 를 다시 실행하세요.
- **피어 관리**: userspace WireGuard 에 UAPI 로 바뀐 피어만 반영합니다. 폐기하면 즉시 핸드셰이크를 거부하고 그 주소의 진행 중 세션을 끊습니다.
  10초마다 상태를 읽어 `connect`·`roaming`·`inactive`(180초)·`config-sharing-suspected` 이벤트를 남깁니다.

핵심 설계:

- **투명 인터셉트**: `iptables ... -j REDIRECT` 로 VPN TCP 를 프록시로 유입시키고,
  `getsockopt(SO_ORIGINAL_DST)` 로 클라이언트가 원래 접속하려던 IP·Port 를 복원합니다.
  (구현: [origdst_linux.go](internal/transparent/origdst_linux.go))
- **동시성**: `Accept` 루프가 연결마다 goroutine 을 띄우고, 각 프로토콜 핸들러는 양방향
  스트림을 독립적으로 처리합니다. 지원하지 않는 트래픽은 즉시 양방향 splice 합니다.
- **형식 기반 탐지**: 포트가 아니라 실제 바이트로 프로토콜을 판단합니다. 클라이언트가 먼저 말하면 그 바이트로,
  침묵하면 업스트림을 연결해 **먼저 말하는 쪽**으로 판단하므로 어느 포트에서든 동작하고, 기다리는 것으로 감사를
  피할 수도 없습니다.
- **TCP 외 트래픽**: UDP·ICMP 등은 커널이 포워딩하므로, `wg0` 패킷 소켓으로 흐름을 감사하고 같은 ACL 로
  방화벽 규칙(`VPN_ACL` 체인)을 만들어 차단합니다.
- **확장성**: 프로토콜 탐지([detect.go](internal/detect/detect.go))와 핸들러가 분리되어,
  새 프로토콜은 핸들러 추가 + dispatch 한 줄로 확장됩니다.

> 연결 수명주기·동시성 모델·프로토콜별 처리·신뢰 경계 등 상세 내부 구조는 [ARCHITECTURE.md](ARCHITECTURE.md) 참고.

---

## 3. 프로토콜별 동작 및 테스트

VPN 연결 후 클라이언트에서 아래를 실행합니다. (데모 백엔드는 `docker compose --profile demo up -d`)

### HTTP / HTTPS (HTTP/1.1, HTTP/2 h2·h2c, SSE, WebSocket)

- TLS 는 SNI 로 leaf 인증서를 즉석 발급하여 종단하고, 업스트림에 재-암호화 재전송합니다. leaf 는 **ECDSA P-256 키 하나**를 같이 쓰고
  유효기간은 7일이며(만료 하루 전에 다시 발급), 크기 상한 LRU 캐시(1024)로 재사용합니다. SNI 가 없으면 목적지 IP 를 IP SAN 에 넣습니다.
- **ALPN 은 업스트림이 정합니다.** 클라이언트의 SNI·ALPN 목록으로 실제 서버와 먼저 TLS 를 맺고, 서버가 고른 값(`h2`, `http/1.1`, 앱 전용 값)을
  클라이언트에게 그대로 돌려줘 양쪽 HTTP 버전이 같습니다. 먼저 맺은 연결은 첫 요청이 그대로 씁니다(5초 넘게 쓰이지 않았으면 서버가 이미
  닫았을 수 있어 새로 맺습니다). 업스트림 검증에 실패하면 사유를 담은 502 페이지를 보여 주고, 앱 전용 ALPN 만 제안한 클라이언트는
  핸드셰이크를 실패시킵니다.
- **업스트림 TLS 하한은 1.2** 입니다. TLS 1.0/1.1 만 지원하는 서버를 검사하려면 `upstream_tls.min_version` 을 낮춥니다(MySQL 서버 구간도 같음).
  업스트림은 먼저 최신 스위트로 맺고, 서버가 비호환으로 거절할 때만 레거시 스위트(정적 RSA·3DES, TLS 1.2 이하)로 한 번 더 시도해 그 서버를
  기억합니다. 그래도 맺을 수 없는 서버는 사유를 담은 502 로 알리고 다음 연결부터 통과시킵니다.
- **레거시 클라이언트도 감사합니다.** 클라이언트 구간의 하한은 TLS 1.0 이며, h2 에 허용되는 스위트가 없는 클라이언트에는 h2 를 제안하지 않습니다
  (RFC 7540 §9.2.2). **ECDSA 를 쓸 수 없는 클라이언트**(RSA 인증 스위트만 쓰는 일부 구형 Java·임베디드 스택)에는 RSA-2048 leaf 를 줍니다
  (키는 처음 필요할 때 한 번 만듦). 클라이언트가 암호 스위트를 골라 감사를 피할 수 없습니다. 두 leaf 를 모두 쓸 수 없는 드문 클라이언트만
  ClientHello 를 보고 손대지 않고 통과시킵니다(HTTP 차단 규칙이 걸릴 수 있는 호스트는 제외).
- **MITM 이 불가능한 TLS 는 접속을 깨지 않습니다.** 인증서 피닝 앱·mTLS 서버·ECH 를 쓰는 클라이언트처럼 종단할 수 없는 연결은
  (피어, SNI) 단위로 1시간 동안 passthrough 로 학습합니다(`intercept.auto_bypass`, §4 참고).
- h2c 는 업스트림에도 **h2c 로 전달**합니다. 평문 HTTP/2 는 협상 수단이 없어 연결당 한 번 프로브하고, h2c 를 못 하는
  서버에는 HTTP/1.1 로 보냅니다(평문 gRPC 같은 h2c 전용 서버도 동작).
- 요청/응답의 **URL·메서드·헤더·상태코드·본문 일부**를 감사 로깅합니다(민감 헤더는 redaction). 헤더는 **양 끝이 실제로 보낸 그대로**
  (`reqHeaders`: 클라이언트 원본, `respHeaders`: 업스트림 원본) 남기고, 프록시가 바꾼 것은 `reqHeadersChanged`·`respHeadersChanged` 로 따로 남깁니다.
- 프록시는 정책이 정한 것 말고는 요청을 바꾸지 않습니다. `X-Forwarded-For` 같은 전달 헤더를 덧붙이지 않으며(VPN 내부 주소 노출 방지),
  클라이언트가 보낸 전달 헤더와 쿼리 문자열은 그대로 전달합니다.
- **압축 본문은 원본 인코딩 그대로 전달**합니다(`Accept-Encoding` 을 바꾸지 않음). gzip·br·zstd 는 **로깅할 때만** 풀어 앞부분 4KB 를
  남깁니다. 본문 변조 규칙이 걸리면 풀어서 치환한 뒤 **같은 인코딩으로 다시 압축**합니다(유한 본문은 `Content-Length` 갱신, 2MiB 이하만).
  풀 수 없는 인코딩(deflate 등)·깨진 데이터·상한을 넘는 본문은 손대지 않고 전달하며 `bodyRewritten:false` 를 남깁니다.
- SSE(`text/event-stream`) 와 chunked 응답은 **버퍼링 없이** 중계하면서 본문 변조(`responseBodyReplace`, 리터럴)를 바이트 흐름에
  그대로 적용하고 내용을 상한까지 로깅합니다(`sse-data`). 압축된 스트림도 받은 만큼 풀고 다시 압축해 바로 내보냅니다. 규칙이 두 청크에
  걸쳐도 매칭됩니다(정규식 변조는 유한 본문에만).
- **WebSocket** 은 HTTP/1.1 Upgrade 와 **HTTP/2 Extended CONNECT(RFC 8441)** 를 모두 중계하며 프레임 내용을 로깅합니다(`ws-frame`).
  HTTP/2 로 온 WebSocket 은 업스트림이 Extended CONNECT 를 지원하면 그것으로, 아니면 HTTP/1.1 Upgrade 로 연결합니다. `websocket` 규칙은
  두 방식에 똑같이 적용되고(`method` 는 `GET` 으로 평가), 차단은 그 스트림에만 403 으로 응답합니다. 압축 확장은 평문을 보기 위해 협상에서
  제외합니다.
- **HTTP 규칙은 Host(`:authority`) 기준**입니다. TLS SNI 와 Host 가 다르면(도메인 프론팅) `domain-fronting` 경고를 남기고,
  `http.block_domain_fronting: true` 면 403 으로 차단합니다(`rule_id: builtin:domain-fronting`). SNI 로 막으려면 `tls` 규칙을 쓰세요.
- `HEAD` 등 본문이 없는 응답(1xx·204·304 포함)은 건드리지 않아 `Content-Length` 가 보존됩니다.
- 비-HTTP TLS 는 종단 후 재암호화해 중계합니다. IMAPS 처럼 **서버가 먼저 말하는** 앱과 **자체 ALPN**(`mqtt` 등)을 쓰는 앱도 동작합니다.
- 명시적 프록시로 가는 `CONNECT` 는 정책 검사 후 터널로 넘깁니다(터널 내용은 불투명).

```bash
curl -v https://example.com/                       # TLS 감청 (경고 없음: ca.crt 신뢰 시)
curl -v --http2 https://www.cloudflare.com/         # h2 (ALPN)
curl -v --http2-prior-knowledge http://<h2c서버>/    # h2c (prior knowledge)
curl -v --http2 http://<h2c서버>/                    # h2c (Upgrade)
```

로그 예:
```json
{"ts":"…","proto":"http","event":"request","method":"GET","clientProto":"HTTP/2.0","upstreamProto":"HTTP/2.0","host":"example.com","path":"/","status":200,
 "duration_ms":83,"action":"allow","flow_id":"45c54af3725e09d0","peer":"peer1","peer_key":"…","src":"10.13.13.2:45806","dst":"93.184.216.34:443","l4":"tcp"}
```

### MySQL (plain / TLS, mysql_native_password / caching_sha2_password)

- 인증 구간은 **바이트 단위로 양방향 릴레이**하여 두 플러그인(사전 auth 실패·RSA 공개키 교환 포함)을
  모두 정상 통과시키고, 인증 완료 후 **커맨드 구간의 쿼리만 디코딩**합니다.
- 접속 서버(버전·인증서 지문 포함)·계정·DB·**인증 플러그인**·TLS 여부·쿼리와 **결과**를 감사 로깅합니다. 결과는 `query-result` 레코드로
  남고 `query_id` 로 `query` 레코드와 이어집니다: 결과 집합의 행 수(`rows`), 영향받은 행 수(`affected_rows`), 오류면 `error_code`·
  `sqlstate`·메시지(자격증명 마스킹). 응답 해석은 로그 전용이라 릴레이를 바꾸지 않습니다.
- 차단 대상 쿼리는 서버로 전달하지 않고 **프로토콜에 맞는 ERR 패킷(1148/42000)** 을 반환하여,
  DataGrip 등에서 연결 끊김 없이 오류 메시지만 노출됩니다. 차단 규칙은 쿼리 원문과 **주석을 제거한 형태** 양쪽에 적용되어
  `DROP/**/TABLE` 이나 `/*!50000 DROP TABLE t */` 도 걸립니다. 로그에는 걸린 규칙과 걸린 부분(`rule_id`·`pattern`·`match`), 쿼리 크기(`sqlBytes`)를 남깁니다.
- **16 MiB 가 넘는 쿼리**는 여러 패킷으로 나뉘어 오는데, 그 전체를 모아서 검사합니다. 첫 패킷만 보면 패딩 뒤에 숨긴 문장이
  감사·차단을 빠져나가기 때문입니다. 명령이 아닌 이어지는 패킷(시퀀스 ≠ 0)은 그대로 릴레이하므로, 파일 데이터 바이트 `0x01` 을
  COM_QUIT 으로 오인해 연결을 끊지 않습니다. `COM_CHANGE_USER`(계정 재인증)도 인식해 이후 감사를 새 계정에 귀속합니다.
- `mysql.max_query_bytes`(기본 64 MiB)보다 큰 쿼리는 **검사 없이 서버로 그대로 흘려보내고**(가용성 우선) `inspected:false` 로
  로깅합니다. 서버라면 받아들였을 쿼리를 프록시가 끊지 않되, 검사하지 못한 사실을 감사에 남깁니다.
- 업스트림 TLS: MySQL 프로토콜에는 호스트 이름이 없고 서버 인증서는 대개 자체서명이라 호스트 이름 검증이 불가능합니다.
  기본은 **검증 없이 인증서 지문을 감사 로그에 기록**(클라이언트 기본 모드 `PREFERRED` 와 같은 신뢰 수준)하며,
  `mysql.upstream_ca_file` 을 지정하면 그 CA 로 체인을 검증합니다.
- 압축 프로토콜은 파싱할 수 없으므로 greeting 에서 숨깁니다. `--compress` 클라이언트는 비압축으로 동작합니다.
- **프록시가 가로챌 수 없는 TLS 연결은 손대지 않고 통과**시켜 클라이언트가 서버와 직접 맺게 합니다(`tls-passthrough`, `bypass_reason`).
  - **TLS 1.0/1.1 만 지원하는 구형 서버**(예: `tls_version=TLSv1` 인 MySQL 5.x): 프록시가 서버에 TLS 를 시도한 뒤에는 통과로 되돌릴 수 없으므로
    (클라이언트는 그 연결의 greeting 으로 인증함), 별도 연결로 서버의 TLS 를 미리 확인해 두고 **첫 연결부터** 통과시킵니다. 확인 연결은
    SSLRequest 와 TLS 핸드셰이크까지만 하며 자격증명은 보내지 않고, 결과는 서버별로 1시간 기억합니다(서버의 `Aborted_connects` 가 1 늘어남).
  - 프록시의 leaf(ECDSA, 쓸 수 없으면 RSA)를 어느 것도 쓸 수 없는 드문 클라이언트. RSA 인증 스위트만 쓰는 구형 클라이언트(yaSSL 기반
    MySQL 5.x 등)는 RSA leaf 로 가로채 검사합니다.
  - **그 서버에 `mysql` 차단 규칙이 걸릴 수 있으면 통과시키지 않습니다**(통과시키면 그 서버에서 규칙이 적용되지 않음). 구형 서버라면 연결 끊김 대신
    사유와 조치를 담은 오류(`ERROR 1105 ... upstream_tls.min_version`)를 보여 주고 `block`(`builtin:mysql-upstream-tls`)으로 기록합니다.
    기본 정책의 `mysql` 규칙은 서버를 지정하지 않아 모든 서버에 걸리므로, 구형 서버를 쓰려면 `upstream_tls.min_version: "1.0"` 으로 낮춰
    **검사한 채로** 쓰거나, 규칙을 `server` 로 좁히세요.
- 서버와의 TLS 가 그 밖의 이유(`mysql.upstream_ca_file` 검증 실패 등)로 실패해도 클라이언트는 원인을 담은 오류를 봅니다.
- `LOAD DATA LOCAL INFILE` 의 파일 전송 구간을 인식해, 파일 바이트(첫 바이트가 `0x01` 등)를 명령으로 오인하지 않고 그대로 중계합니다.
- 3306 외 포트의 MySQL 도 서버 greeting 으로 자동 인식합니다.

```bash
mysql -h 172.28.0.11 -u auditor -pauditpw demo -e "SELECT 1;"
mysql -h 172.28.0.11 -u auditor -pauditpw demo -e "DROP TABLE demo;"   # 정책상 차단됨
```

### SSH (패스워드 인증, SFTP, Port Forwarding)

- 프록시가 자체 host key 로 클라이언트 SSH 를 종단하고, 캡처한 **패스워드로 실제 서버에 재인증**합니다.
  패스워드 방식과 **keyboard-interactive**(PuTTY 등 GUI 클라이언트) 를 모두 지원하며, 업스트림에도 두 방식을
  함께 시도합니다. 공개키 인증은 원리상 MITM 불가하므로, 해당 키 시도는 감사 로깅 후 정중히 거절하여
  클라이언트가 **패스워드로 자연스럽게 폴백**하도록 합니다(하드 실패 방지). `ssh.intercept: false` 로 두면
  SSH 를 아예 passthrough 합니다.
- **MITM 할 수 없는 서버는 passthrough**: host key 를 내밀기 전에 실제 서버가 받는 인증 방식을 확인합니다(비밀번호는 보내지 않음,
  결과는 서버별로 1시간 캐시). GitHub 처럼 **공개키만 받는 서버**나 프록시와 공통 알고리즘이 없는 서버는 MITM 하면 접속 자체가
  불가능하므로 손대지 않고 통과시키고, 서버 식별 정보(`serverVersion`, `hostKeySha256`)와 흐름을 감사합니다(`ssh`/`uninspectable`).
  L7 감사가 반드시 필요하면 `ssh.block_uninspectable: true` 로 이런 연결을 메시지와 함께 거부합니다.
- 세션의 `exec`/`shell`/`pty`/`env`, `subsystem sftp`, `direct-tcpip`(포트포워딩),
  원격 포워딩(`tcpip-forward`), X11·에이전트 포워딩 요청(`forward-request`)을 감사 로깅합니다. SFTP 는 open/remove/rename/mkdir 등
  파일 연산까지 파싱하며, open 에는 `access`(read=다운로드, write=업로드)와 `flags` 를 남깁니다. **전송량**은 파일을 닫을 때(또는 세션이
  끝날 때) `ssh-sftp`/`close` 레코드 하나에 `path`·`bytes_read`·`bytes_written` 으로 남습니다(서버가 보낸 데이터, 성공으로 응답한 쓰기).
- 서버가 되돌려 여는 채널(원격 포워딩, **X11 `-X`, 에이전트 `-A`**)을 클라이언트에게 릴레이합니다(`reverse-channel`).
  에이전트·X11 포워딩은 `channel: [agent]`/`[x11]` 규칙으로 거부할 수 있습니다(요청·채널 양쪽에서 정책 확인).
- **호스트 키는 고정된 Ed25519 키 하나**이며 재시작해도 같습니다. fingerprint 를 `run.sh` 출력과 CA 안내 페이지에 공개하므로
  확인 창에서 대조할 fingerprint 는 하나입니다(확인 창은 SSH 클라이언트가 대상 서버마다 처음 한 번씩 띄웁니다). 실제 서버의 키 확인은 프록시가 대신합니다. 목적지별로 처음 본 키를
  `wg-config/ca/ssh_known_upstreams.json` 에 기록하고(TOFU), 달라지면 `upstream-hostkey-changed` 경고를 남깁니다.
  `ssh.block_on_host_key_change: true` 면 비밀번호를 보내기 전에 거부합니다. 정상적인 키 교체라면 그 파일에서 항목을 지우세요.
- 대화형 셸의 **입력 줄을 감사**(`shell-input`)하고 `command_regex` 규칙을 적용합니다. 터미널이 에코하지 않는 입력(비밀번호)은
  `<redacted: not echoed>` 로 기록합니다. 프록시는 명령이 아니라 키 입력을 보는 것이므로 이 필터는 **best-effort** 입니다.
  확실한 차단이 필요하면 `channel: [shell]` 규칙으로 셸을 막으세요.
- 차단은 `protocol: ssh` 규칙으로 합니다(§4). 채널(`shell`·`exec`·`sftp`·`subsystem`·`direct-tcpip`·`tcpip-forward`·`x11`·`agent` 등),
  명령, 포워딩 목적지, 서버, 사용자를 조합합니다. 차단한 shell·exec 는 PuTTY 등에서 오류 창 없이 사유를 stderr 로 보여 주고
  `exit-status` 1 로 정리합니다(PRD §10.2).
  채널 조건 없이 `user`/`server` 만 있는 규칙은 세션 전체를 거부합니다. 인증 단계에서 `SSH_MSG_USERAUTH_BANNER` 로 사유를 보낸 뒤
  인증을 실패시키며, 업스트림에는 접속하지 않습니다. 클라이언트가 그 뒤에 비밀번호를 보내도 쓰거나 기록하지 않고 버립니다.
  연결 규칙에 걸린 SSH 도 같은 배너를 보내되, 남은 인증 방식으로 `publickey` 만 알려 비밀번호를 묻지 않게 합니다.
- SFTP 를 차단하면 프록시가 모든 연산을 거부하는 SFTP 서버처럼 응답합니다. 클라이언트가 치명적 오류로 끝나지 않고
  연산마다 정책 메시지를 보여 줍니다.
- 22 외 포트의 SSH 도 배너로 자동 인식합니다.

```bash
# 데모 SSH 이미지는 2222 포트에서 대기합니다
ssh -p 2222 audit@172.28.0.12                  # 최초 host key 확인 후 접속 (비밀번호 auditpw)
sftp -P 2222 audit@172.28.0.12                 # SFTP 파일 연산 로깅
ssh -p 2222 -L 9000:example.com:80 audit@172.28.0.12   # 로컬 포트포워딩(direct-tcpip)
```

---

## 4. 설정과 정책

| 파일 | 내용 |
|---|---|
| [config/proxy.yaml](config/proxy.yaml) | 동작 설정: `quic_mode`, `upstream_tls`, `http`, `detection`, `dns`, `internal_network`, `admin`, `logging`, `mysql`, `ssh` |
| [config/policy.yaml](config/policy.yaml) | 접근 제어 정책: `intercept`(인스펙션 대상·bypass), `rules`(차단·리다이렉트·허용), `modify`(전송 중 변조) |

두 파일의 각 항목은 파일 안 주석에 설명이 있습니다. 모르는 키는 오류입니다.

### 규칙

기본은 **Allow + 전수 Audit** 입니다. 규칙은 위에서 아래로 평가하며 **처음 일치한 enforce 규칙**을 적용합니다.

```yaml
version: 1
default: allow
rules:
  - id: block-admin-delete
    protocol: http
    match: { method: [DELETE], host: "*.example.com", path_prefix: "/admin" }
    action: { type: block_page, status: 403 }
  - id: no-drop-in-prod
    protocol: mysql
    match: { server: "10.0.5.10:3306", command: [DROP, TRUNCATE] }
    action: { type: deny, message: "정책에 의해 차단된 쿼리입니다" }
    mode: monitor          # 차단하지 않고 "차단되었을 것"만 기록
  - id: no-remote-forward
    protocol: ssh
    match: { channel: [tcpip-forward] }
    action: { type: deny, message: "원격 포트 포워딩은 허용되지 않습니다" }
```

| protocol | match 키 | action | 차단 응답 |
|---|---|---|---|
| `any`·`tcp`·`udp` | `cidr`, `port` | `allow`, `deny` | 탐지한 프로토콜의 형식(HTTP 403, MySQL ERR, SSH 배너 후 인증 실패, 서버-우선 텍스트 인사말, TLS 는 `tls` 행과 같음), 그 밖의 TCP 는 RST, UDP·ICMP 는 ICMP prohibited |
| `tls` | `cidr`, `port`, `sni` | `allow`, `deny` | 인스펙션 대상이면 종단 후 안쪽 프로토콜에 맞는 응답, 인스펙션하지 않는 TLS(대상 선별 밖, 수동·자동 bypass)는 TLS `access_denied` alert |
| `http` | `method`, `host`, `path_prefix`, `path_regex` | `allow`, `block_page`(=`deny`), `redirect`(302/307, `location`) | 403 페이지 또는 리다이렉트. h2 는 해당 스트림에만 |
| `websocket` | `http` 와 같음 | `allow`, `block_page`/`deny` | 업그레이드 거부 후 403 |
| `mysql` | `server`, `user`, `query_regex`, `command` | `allow`, `deny` | ERR 패킷(1148/42000), 연결 유지 |
| `ssh` | `server`, `user`, `channel`, `command_regex`, `forward_host`, `forward_port`, `subsystem` | `allow`, `deny` | 세션: 배너 후 인증 실패. 채널 open: 채널 거부(administratively prohibited). shell·exec: stderr 메시지 + `exit-status` 1. sftp: 요청마다 `PERMISSION_DENIED`. `tcpip-forward`: 요청 실패 |

- 목록 조건은 하나라도 맞으면 되고, 서로 다른 키는 모두 맞아야 합니다. 모든 대상은 `host: "*"`, `user: "*"`, `cidr: "0.0.0.0/0"` 처럼 명시합니다.
- 평가 시점마다 해당 프로토콜의 규칙만 봅니다: 연결 수락(`any`·`tcp`·`udp`·`tls`), HTTP 요청, MySQL 쿼리, SSH 세션·채널.
- **monitor 규칙은 평가를 멈추지 않습니다.** dry-run 규칙을 위에 추가하는 것만으로 아래의 차단 규칙이 꺼지지 않게 하기 위해서입니다.
- `command` 는 SQL 문의 첫 키워드이며, 주석을 제거하고 `;` 로 나눈 각 문장을 봅니다. `query_regex` 는 원문과 주석 제거 형태 모두에 적용합니다.
- HTTP 규칙은 경로의 원문과 **정규화 형태**(퍼센트 디코딩, `\`→`/`, `//`, `.`/`..`, 경로 파라미터 제거) 양쪽에 적용되며, host 규칙은 Host(`:authority`)에 적용됩니다.
- `modify` 는 접근 제어가 아니라 **일치하는 항목을 모두** 적용합니다: `modify.http`(헤더·본문), `modify.mysql_query`, `modify.ssh_exec`.

### 운영 중 실수 방지

- **검증**: 문법, 모르는 키, 정규식 컴파일, **중복 규칙**(id 또는 같은 매처), **앞선 규칙에 가려 도달할 수 없는 규칙**을 거부하며
  `파일:줄` 위치를 표시합니다. `mysql` 규칙이 DataGrip 등의 초기화 쿼리(`SELECT @@version` 등)와 일치하면 **경고**합니다.
- **사전 점검**: `docker compose exec vpn-proxy vpnproxy --check`
- **핫 리로드**: `docker compose kill -s HUP vpn-proxy`(`./run.sh` 재실행도 리로드합니다). 실패하면 **기존 정책이 유지**됩니다.
  새 규칙은 이미 열린 연결의 HTTP 요청·MySQL 쿼리·SSH 채널에도 적용됩니다(연결 규칙은 연결 시작 시점 기준).
- **부팅 시 잘못된 정책**: 마지막으로 검증을 통과한 사본(`wg-config/ca/last-good/`)으로 동작하며, 없으면 시작을 거부합니다. `./run.sh` 는 이를 오류로 보고합니다.

### 가로채기 대상 (policy.yaml 의 `intercept`)

- `intercept.only`/`bypass`: 대상 밖의 흐름은 종단하지 않고 통과시킵니다(흐름 로그 `action: bypass`, `bypass_reason`). 항목은
  `cidr`(또는 `ip`)·`ports`·`sni`(와일드카드)·`protocol` 을 조합하며 모두 맞아야 합니다(PRD §6.4). `protocol` 은 바이트로 탐지한
  프로토콜(`tls`·`http`·`ssh`·`mysql`, 하나 또는 목록)이고 TLS 는 복호화 전 기준입니다. 예: `only: [{protocol: [tls, http]}]`,
  `bypass: [{protocol: ssh, cidr: "10.0.0.0/8"}]`. bypass 가 only 보다 우선합니다. 서버가 먼저 말하는 흐름(MySQL 등)은 프로토콜이
  드러난 뒤에 판정합니다. 예전처럼 proxy.yaml 에 두면 경고와 함께 적용하며, 두 파일에 모두 있으면 거부합니다.
- `intercept.auto_bypass`(기본 true): MITM 할 수 없는 연결을 **(피어, SNI)** 단위로 1시간 동안 통과시키도록 학습합니다(SNI 가 없으면
  목적지 IP, 피어는 공개키). 원인은 클라이언트의 인증서 거부(피닝), 업스트림의 클라이언트 인증서 요청(mTLS), ECH 를 쓰는 클라이언트의
  `ech_required` 거부, 맺을 수 없는 업스트림 TLS 입니다. 인증서 거부는 최근 프록시 인증서를 받아들인 적이 있는 피어만 학습합니다(CA 를
  아직 설치하지 않은 기기는 학습하지 않음). ClientHello 에 ECH 확장이 있는 것만으로는 학습하지 않습니다(브라우저의 GREASE). ECH 는 바깥
  이름(public_name)으로 학습합니다. HTTP 차단 규칙이 걸릴 수 있는 호스트는 제외하고, 리로드하면 비웁니다.

### 업스트림 신뢰와 HTTP 설정 (proxy.yaml)

- `upstream_tls`: 기본은 업스트림 인증서를 시스템 루트로 검증하고 TLS 1.2 이상만 맺습니다. 사내 CA 는 `ca_file`, 특정 호스트만 예외는
  `insecure_hosts`, 구형 서버는 `min_version: "1.0"`/`"1.1"`.
- `http.block_domain_fronting`(기본 false): TLS SNI 와 Host 가 다른 요청을 차단합니다.

설정 밖의 운영 노브(환경 변수): `PROXY_MAX_CONNS`(동시 연결 상한, 기본 8192), `PROXY_UPSTREAM_INSECURE`, `QUIC_MODE`/`BLOCK_QUIC`, `ADMIN_PASSWORD`.

---

## 5. 로깅 및 감사

- 모든 이벤트는 **JSON Lines** 로 `./logs/audit.log` 와 stdout(`docker compose logs`)에 함께 기록합니다. 파일은 크기(와 하루) 기준으로
  로테이션하며 `logging.max_size_mb`·`retention_days`·`max_files` 로 조정합니다. `docker logs` 도 50MB×5 로 로테이션합니다.
- **공통 필드**: `ts`, `flow_id`, `peer`(피어 이름), `peer_key`(공개키), `src`, `dst`, `l4`, `proto`, `host`(`host_source`: sni/dns/ip),
  `action`(`allow`·`block`·`monitor`·`passthrough`·`bypass`), `rule_id`(일치한 규칙), 흐름 종료에는 `bytes_up`·`bytes_down`·`duration_ms`.
  `flow_id` 는 피어 공개키·출발지·목적지·L4·시작 시각으로 만들며, 한 세션의 모든 레코드에 같은 값이 붙습니다.
- **TCP 흐름 레코드**(`category: "flow"`): 시작(`accepted`/`blocked`/`dial-failed`)과 끝(`closed`)을 기록합니다. `proto` 는 탐지한 프로토콜
  (`tls`, `http/1.1`, `mysql`, `ssh`, `unknown` 등)입니다. UDP·ICMP 는 `flow-open`·`flow-close`(유휴 60초 후)입니다.
- **프로토콜 이벤트**: `http`/`http3`(요청, 헤더, 본문 앞부분 4KB, `sse-data`, `ws-frame`, `domain-fronting`), `mysql`(접속·인증 플러그인,
  쿼리, `query-result`, 차단 시 `pattern`·`match`·`sqlBytes`), `ssh`·`ssh-sftp`(인증 결과, 채널, exec, SFTP 작업·경로·바이트 수, 포워딩),
  `dns`(`name`·`qtype`·`rcode`·`answers`), `tls`, `tls-passthrough`.
- **VPN 접속 이벤트**(`proto: "wg"`): `peer-added`·`peer-revoked`(`sessions_closed`)·`peer-reissued`·`connect`·`roaming`·`inactive`·
  `config-sharing-suspected`. `endpoint`·`last_handshake`·`rx_bytes`·`tx_bytes` 를 담습니다.
- **마스킹**: `Authorization`·`Cookie`·`Set-Cookie` 등 인증 헤더, 폼/JSON/쿼리의 자격증명 필드, MySQL 쿼리의 비밀 값, SSH `env`·exec 인라인
  자격증명은 `<redacted>` 로 남깁니다. SSH 비밀번호와 MySQL 인증 응답은 기록하지 않습니다. 에코되지 않은 셸 입력도 남기지 않습니다.
- 로그에는 본문 샘플과 SQL 이 들어 있으므로 파일은 0600 입니다. **VPN 사용자에게 감사를 알리고 동의를 받으며, 보존 기간과 접근 권한을 정해 운영하세요.**

---

## 6. 설계 판단 · 보안 노트

- **가용성 우선**: 미지원/미탐지 트래픽은 절대 변조하지 않고 splice 합니다. 탐지는 요청 라인 전체 형식을 보므로 RTSP(`OPTIONS rtsp://…`),
  Redis(`GET foo`), 첫 바이트가 0x16 인 바이너리 프로토콜을 HTTP/TLS 로 오인하지 않습니다. half-close 후에도 데이터가 흐르는 한 연결을 끊지 않습니다.
- **비-HTTP TLS**: TLS 종단 후 평문이 HTTP 가 아니면 먼저 맺은 업스트림 TLS 로 재-암호화하여 중계합니다. 클라이언트가 침묵하면 먼저 말하는
  쪽을 기다리므로 IMAPS 같은 서버-우선 앱도 멈추지 않고, 자체 ALPN 도 실제 서버가 고른 값을 그대로 전달합니다.
- **탐지 시간과 감사의 분리**: 스니핑 타임아웃은 "언제 업스트림을 연결할지"만 정합니다. 첫 바이트를 늦춰도 분류되므로 시간 끌기로 정책을 피할 수 없습니다.
- **커널 모듈 불필요**: 유저스페이스 `wireguard-go` 로 어떤 Linux/Docker 환경에서도 재현됩니다
  (`/dev/net/tun` + `NET_ADMIN` 만 필요).

## 7. 추가 기능(창의성)

- **HTTP/3 처리 3모드**(`quic_mode`, PRD §7.1): `block_for_fallback`(기본, UDP/443 REJECT + `Alt-Svc` 제거로 h3 발견 차단 → 감청
  가능한 TCP 경로 고정), `inspect`(QUIC 를 REDIRECT 해 **quic-go 기반 HTTP/3 종단·역프록시**로 감청/차단), `passthrough`.
  예전 이름 `block`·`mitm` 도 경고와 함께 받습니다.
- **연결 레벨 ACL**: 전 프로토콜(passthrough·UDP·ICMP 포함)을 IP/Port/SNI 로 차단, 프로토콜별 적절한 차단 응답.
- **대상 선별**(`intercept.only`/`bypass`)과 **자동 통과**(`auto_bypass`): mTLS·인증서 피닝 앱을 수동 지정하거나, MITM 이
  불가능하다고 드러나면 그 피어에 대해 자동으로 MITM 에서 제외(HTTP 규칙이 걸릴 수 있는 호스트는 제외).
- **업스트림 TLS 신뢰 세분화**: 전역 `upstream_tls.insecure` 외에 사내 CA 추가(`ca_file`)·호스트별 예외(`insecure_hosts`)를 지원하고,
  검증 실패는 사유를 담은 안내 페이지로 반환.
- **전 프로토콜 변조**: HTTP 헤더·본문, MySQL 쿼리, SSH `exec` 명령 재작성(양방향).
- **정책 핫 리로드 + 엄격한 검증**: SIGHUP 으로 무중단 반영, 잘못된 설정은 거절하고 기존 정책 유지. `--check` 사전 점검, last-known-good 부팅.
- **포트 무관 프로토콜 탐지**: TLS/HTTP/h2c/SSH 는 클라이언트 바이트로, MySQL 과 서버-우선 SSH 는 서버 바이트로 어느 포트에서든 식별.
- **TCP 외 트래픽 감사**: UDP·ICMP 흐름 로그와 방화벽 차단.
- **대화형 SSH 입력 감사**: 입력 줄 로깅과 best-effort 명령 차단, 비밀번호 자동 마스킹.
- **IPv6 풀터널**: 클라이언트는 항상 `::/0` 을 터널로 보냅니다(새는 경로 없음). v6 egress 가 있으면 v6 `SO_ORIGINAL_DST` +
  ip6tables REDIRECT 로 똑같이 가로채고, 없으면 즉시 거부해 클라이언트가 IPv4 로 넘어가게 합니다. Docker 네트워크 v6 egress 는
  `docker-compose.ipv6.yml` 오버레이로 opt-in(기본은 IPv4 전용이라 `run.sh` 안전).
- **자기 자신으로의 재귀 접속 차단**: 원 목적지가 프록시 자신인 연결(예: `10.13.13.1:8888`)은 즉시 RST 로 끊습니다. 그대로 두면 프록시가 자기에게
  다시 접속하기를 끝없이 반복해 연결 하나로 fd·메모리를 소진시킵니다. accept 오류는 지수 백오프로 재시도합니다.
- **리소스 상한**: 동시 연결 수(`PROXY_MAX_CONNS`, 기본 8192, 초과 시 새 연결만 깔끔히 종료), leaf 인증서 캐시(LRU 1024),
  압축 본문 디코딩(샘플 크기·zstd 창 8MiB), SFTP 핸들 표,
  DNS 동시 질의·대응 표, SSH TOFU 기록까지 모두 상한을 두어, 클라이언트가 많은 목적지로 연결해도 메모리·goroutine 이 무한히 늘지 않습니다.
- **연결 단위 장애 격리**: 연결마다 띄우는 고루틴은 모두 panic 을 그 자리에서 멈추고(`internal/safe`) 그 연결만 닫습니다. 파서
  결함 하나가 모든 사용자의 터널을 끊지 않습니다. 클라이언트·서버 바이트를 해석하는 파서는 퍼징 테스트(`Fuzz*`)로 검증합니다.
- **고정 SSH 호스트 키 + 업스트림 TOFU**: 사용자가 확인할 fingerprint 는 하나이고, 실제 서버의 키 변경은 프록시가 경고·차단합니다.
- **피어별 감사 귀속**: 감사 레코드마다 피어 이름과 공개키를 붙입니다.
- **레거시 TLS 호환**: ECDSA 를 못 쓰는 클라이언트에는 RSA leaf(감사 유지), 필요한 서버에만 레거시 스위트 재시도, 맺을 수 없으면 통과로 학습.
- **민감정보 마스킹**(HTTP 헤더·MySQL 자격증명·SSH env)과 **prepared-statement 파라미터 디코딩**.
- **caching_sha2_password full-auth 릴레이**, **SFTP 파서**, SSH 원격 포워딩·keyboard-interactive, **CA·host key 영속화**.
- **SSH 업스트림 host key 지문·MySQL 업스트림 인증서 지문 기록**.

## 8. 한계 및 확장 포인트

- HTTP/3(QUIC) 는 기본 `block_for_fallback`, 필요 시 `quic_mode: inspect`(또는 `QUIC_MODE=inspect`)로 **종단 MITM**(quic-go `http3`).
  inspect 경로는 UDP REDIRECT + conntrack 역변환을 쓰며 업스트림은 요청 authority 로 다이얼합니다. 연결 마이그레이션 등
  일부 QUIC 시나리오는 범위 밖이고, 기본값은 `block_for_fallback` 이라 `run.sh` 안정성에 영향이 없습니다(기본값은 PRD §14.2 에서 미결).
- SSH 공개키 인증은 MITM 불가(설계상) → 패스워드/keyboard-interactive 지원, 공개키 시도는 정중히 거절해 폴백 유도.
  서버가 비밀번호 계열을 아예 받지 않으면 MITM 대신 passthrough(또는 `ssh.block_uninspectable` 로 거부)합니다. 서버가 받는 방식은
  사용자 이름을 알기 전에 `root` 로 물으므로, 사용자별로 방식이 다른 서버(`Match User`)는 판정이 어긋날 수 있습니다.
- **클라이언트 구간**의 TLS 하한은 **TLS 1.0** 입니다(가용성 우선: 레거시 전용 클라이언트도 가로챔). 현대 클라이언트는 1.3 을 협상하며,
  HTTP/2 는 1.2 미만에서 협상되지 않습니다(그 경우 HTTP/1.1 로 종단). 터널 밖 공격자에게 다운그레이드를 강제당할 표면은 아닙니다(클라이언트
  구간은 WireGuard 로 보호). 업스트림 구간의 하한은 1.2 입니다(`upstream_tls.min_version`).
- 업스트림을 클라이언트 핸드셰이크보다 먼저 맺으므로, HTTP 규칙으로 차단할 요청도 실제 서버와 TLS 핸드셰이크까지는 합니다(요청은 전달하지 않음).
- ECH 를 쓰는 사이트는 첫 연결이 한 번 실패한 뒤 통과합니다. 학습 키가 바깥 이름이라, 같은 바깥 이름을 쓰는 사이트는 그 피어에서 함께
  통과합니다.
- 전송 중 UDP/443 은 `block_for_fallback` 모드에서 QUIC 가 아닌 UDP 서비스까지 함께 막습니다(QUIC 봉쇄의 대가). 필요하면 `passthrough` 로 두세요.
- 투명 인터셉트 특성상 커널이 먼저 SYN-ACK 를 보내므로, 닫힌 TCP 포트가 `nc -z` 에는 "열림"으로 보일 수 있습니다(연결 직후 종료). SSH 는
  인증 전에 업스트림 도달성을 확인해 비밀번호를 받지 않고 끊습니다.
- SSH 대화형 입력 필터는 best-effort 입니다. 별칭·스크립트·`eval` 처럼 실행 시점에 만들어지는 명령은 볼 수 없고, 터미널 폭을 넘겨 줄이 바뀐 명령을
  편집하면 잘못 읽을 수 있습니다. 확실한 차단은 `channel: [shell]` 규칙을 쓰세요.
- 첫 줄의 토큰 중간에서 5초 넘게 멈추는 클라이언트는 미지원 프로토콜로 보고 passthrough 합니다(가용성 우선).
- 정방향 프록시로 가는 `CONNECT` 는 HTTP/1.1 에서 터널로 중계하고, HTTP/2 위에서는 501 로 거절합니다. 비-HTTP TLS 는 관찰만 합니다.
- UDP·ICMP 는 흐름 메타데이터만 감사합니다(페이로드 미기록).
- MySQL 은 `mysql.max_query_bytes`(기본 64 MiB) 이하의 쿼리만 검사합니다. 그보다 큰 쿼리는 가용성을 위해 검사 없이 릴레이하므로
  차단 규칙이 적용되지 않습니다(그 사실은 `inspected:false` 로 로깅). 상한을 올리면 더 큰 쿼리까지 검사하지만 그만큼 버퍼 메모리를 씁니다.
- SSH 호스트 키가 하나이므로 클라이언트는 서버가 달라도 같은 키를 봅니다. 서버 구분과 키 변경 감지는 프록시의 TOFU 기록이 맡습니다.
- 사용자별로 세션을 거부하는 `ssh` 규칙은 사용자 이름을 인증 단계에서야 알 수 있으므로, 배너를 보낸 뒤에도 클라이언트가 비밀번호를
  물을 수 있습니다(입력해도 버리며 인증은 실패). 연결 전체 차단은 비밀번호를 묻지 않습니다.
- 업스트림에 레거시 스위트(정적 RSA·3DES)를 쓰는 것은 그것 없이는 맺을 수 없는 서버에만이며, 순방향 비밀성이 없는 그 연결은 서버
  자체의 한계입니다. 클라이언트 구간의 레거시 스위트는 WireGuard 터널 안에서만 쓰입니다.
- 서버가 받는 SSH 인증 방식 확인은 사용자 이름을 알기 전 `root` 로 질의하므로, `Match User` 로 사용자마다 방식이 다른 서버는 passthrough
  판정이 어긋날 수 있습니다.
- QUIC 모드는 **부팅 때** 정해집니다(방화벽 규칙 때문). 우선순위: `QUIC_MODE` 환경변수 → 레거시 `BLOCK_QUIC` → `proxy.yaml` 의
  `quic_mode` → 기본 `block_for_fallback`. 리로드로는 바뀌지 않습니다. `inspect` 모드의 h3 는 원 목적지 IP 를 복원할 수 없어 IP/CIDR ACL 과
  `intercept.bypass` 가 적용되지 않습니다(SNI·포트 기반 차단은 적용됨).
- h2c 는 prior-knowledge(preface) 와 `Upgrade: h2c` 방식을 **모두 지원**합니다(`x/net/http2/h2c`).
- **IPv6 egress 는 opt-in, 풀터널은 항상**: 기본 compose 네트워크는 IPv4 전용이라 v6 비지원 호스트에서도 `run.sh` 가
  항상 동작합니다. 완전한 v6 egress 가 필요하면 오버레이로 켭니다:
  `docker compose -f docker-compose.yml -f docker-compose.ipv6.yml up -d`
  피어 설정은 어느 경우든 IPv6 주소(ULA)와 `::/0` 을 담습니다. `::/0` 을 빼면 IPv6 가 있는 macOS·iOS·Linux 클라이언트의 v6
  트래픽이 VPN 을 우회해 감사·정책 밖으로 나갑니다. 엔트리포인트가 v6 외부 경로를 감지하면 v6 를 가로채고, 없으면 터널의 v6 를
  **즉시 거부**(TCP RST, 그 밖은 ICMPv6 prohibited)합니다. 프록시로 종단했다가 업스트림에서 실패하면 v6 를 먼저 쓰는 브라우저가
  "연결은 됐지만 업스트림 실패"로 멈추지만, 연결 단계에서 거부하면 곧바로 IPv4 로 넘어갑니다. 터널 주소가 ULA 라서 대부분의
  클라이언트는 처음부터 IPv4 를 고릅니다.

---

## 9. 디렉터리 구조

```
cmd/proxy/                   # 진입점 · 연결 디스패처(main) · VPN 서버 관리(vpn) · ctl 명령 · 폐기 세션 목록
internal/wgpeer/             # 피어 키·PSK·주소, UAPI 동기화, 클라이언트 설정·QR, 접속 이벤트 판정
internal/dnsproxy/           # 터널 DNS 리졸버 · 피어별 IP→도메인 대응
internal/netguard/           # 피어 격리·내부망 보호(TCP 판정 + VPN_GUARD 방화벽 규칙)
internal/portal/             # http://10.13.13.1 CA 안내 페이지 · 관리 화면
internal/control/            # `vpnproxy ctl` 유닉스 소켓 API
internal/transparent/        # prefix 재생 · 먼저 말하는 쪽 판별 · ClientHello 피킹 · Splice · SO_ORIGINAL_DST
internal/detect/             # 프로토콜 탐지
internal/tlsmitm/            # 로컬 CA · 동적 leaf 인증서
internal/httpproxy/          # HTTP/1.1·h2·h2c·SSE·WS · 정책 · 감사/변조
internal/quicproxy/          # HTTP/3(QUIC) 종단 MITM (quic_mode: inspect)
internal/mysqlproxy/         # MySQL 핸드셰이크 릴레이 · 쿼리 감사/차단/변조 · stmt 파라미터
internal/sshproxy/           # SSH MITM · 채널/SFTP/포워딩 감사/차단/변조 · 대화형 입력 감사
internal/nontcp/             # UDP·ICMP 흐름 감사 · ACL 방화벽 규칙
internal/refusal/            # 차단 시 서버-우선 텍스트 프로토콜(FTP·SMTP·POP3·IMAP·Telnet)의 거부 인사말
internal/safe/               # 연결 단위 panic 격리(Recover/Go)
internal/policy/  internal/config/  internal/audit/   # 정책(ACL·변조·리다렉션)·설정·감사(피어 이름 표기)
docker/entrypoint.sh         # WireGuard + iptables + 프록시 기동
Dockerfile · docker-compose.yml · docker-compose.ipv6.yml(opt-in) · run.sh · config/proxy.yaml · config/policy.yaml
README.md · ARCHITECTURE.md · CLAUDE.md   # 실행·정책 / 내부 구조 / 작업 가이드
*_test.go                    # 패키지별 단위/통합 테스트
fuzz_test.go                 # 클라이언트·서버 바이트를 해석하는 파서의 퍼징 대상(Fuzz*)
```

> 테스트 실행: `go test -race ./...` (WireGuard 터널 없이 프록시 로직을 검증). 파서 퍼징: `go test ./internal/mysqlproxy -run '^$' -fuzz FuzzDecoders -fuzztime 60s` 처럼 대상별로 실행합니다.
