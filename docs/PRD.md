# WireGuard 기반 VPN 트래픽 인스펙션 프록시 PRD

Nov 28, 2026 · @찐찐

## 1. 개요

이 PRD는 WireGuard Full-Tunnel로 들어오는 트래픽을 VPN 서버에서 선별 복호화·감사·차단하는 Go 기반 인라인 프록시의 요구사항을 정의한다. 원본 과제 명세를 기반으로 하되, WireGuard가 L3 터널만 제공한다는 점에서 빠져 있던 전제조건 7가지와 WireGuard 서버 운영 요건 13가지를 보완했다.

WireGuard는 UDP 위에서 IP 패킷을 암호화해 전달할 뿐, 애플리케이션 계층은 해석하지 않는다. 따라서 프록시는 터널 종단에서 IP 패킷을 TCP/UDP 세션으로 재구성한 뒤 프로토콜을 식별해야 한다.

### 1.1 용어 정의

| 용어 | 정의 |
| --- | --- |
| VPN 서버 | 모든 클라이언트 피어의 허브 역할을 하는 WireGuard 피어. WireGuard는 대칭 피어 구조이므로 관례적 명칭이다. |
| VPN 클라이언트 | 공식 WireGuard 앱을 사용하는 단말 측 피어 |
| 인스펙션 | 트래픽을 평문 수준에서 관찰·로깅·변조·차단하는 행위 (원본의 "감청") |
| Passthrough | 내용 해석·변조 없이 원본 그대로 중계 |
| Bypass | 인스펙션 대상에서 제외되어 passthrough로 처리되는 상태 |
| 업스트림 | 클라이언트가 실제로 접속하려는 목적지 서버 |

### 1.2 원본 명세 대비 변경점

| # | 영역 | 원본 | 변경 내용 |
| --- | --- | --- | --- |
| 1 | WireGuard 구현·Docker 권한 | 정의 없음 | 허용 구현 방식과 호스트 전제조건 명시 (§3) |
| 2 | 클라이언트 설정 배포 | 정의 없음 | run.sh가 피어 설정 파일과 QR 코드 생성 (§4.1) |
| 3 | Full-Tunnel 세부 | AllowedIPs 언급 없음 | IPv6, DNS, NAT, MTU/MSS 규정 (§5) |
| 4 | 트래픽 식별 | IP, Port 기반 | 세션 재구성 + 콘텐츠 기반 탐지 + SNI/Host 식별 (§6) |
| 5 | Passthrough 범위 | TCP 중심 | UDP, ICMP, QUIC 포함 (§7) |
| 6 | 경고 없는 TLS | 무조건 | Root CA 신뢰 전제 + 복호화 불가 예외 (§4.2, §7, §8) |
| 7 | SSH 오류 없음 | 무조건 | 호스트 키 확인 절차 기준 명시 (§4.3) |
| 8 | 서버 측 피어 설정 | 정의 없음 | 피어별 AllowedIPs를 /32·/128로 제한하고 터널 주소 고정 할당 (§4.1) |
| 9 | 피어 식별 | 정의 없음 | 출발지 터널 IP를 피어별 AllowedIPs 표에 대조해 식별 (§6.1) |
| 10 | NAT 환경 Endpoint | 정의 없음 | 사설 대역 탐지 시 경고, IPv6 Endpoint 표기 규정 (§4.1) |
| 11 | 터널 MTU | 정의 없음 | WG\_MTU 설정과 오버헤드 계산 기준, MSS 처리 방식 (§4.1, §5) |
| 12 | IPv6 완전 지원 | 정의 없음 | Docker IPv6 활성화와 호스트 IPv6 이그레스를 전제로 명시 (§5) |
| 13 | 터널 내부 접근 통제 | 정의 없음 | 피어 간 격리, 내부망 보호, 관리 화면 인증 (§3.2, §5) |
| 14 | 키·피어 운영 | 정의 없음 | 키 파일 권한 0600, 피어별 PresharedKey, 무중단 피어 추가 (§4.1) |
| 15 | 접속 이벤트 로깅 | 정의 없음 | 핸드셰이크 기반 접속·로밍·종료 판정과 기록 (§11.4) |
| 16 | 피어 폐기 | 정의 없음 | 즉시 핸드셰이크 거부, 진행 중 세션 종료, 재발급 시 새 키 (§4.1) |
| 17 | 단말당 피어 1개 | 정의 없음 | 설정 공유 금지와 공유 의심 경고, QR 코드 PNG 보호 (§4.1, §11.4) |
| 18 | 업스트림 도달성 | 정의 없음 | 평가 대상 서버의 도달 조건과 내부 대상 허용 목록 (§5, §14.2) |
| 19 | 재시작 후 재연결 | 정의 없음 | 설정 변경 없는 재연결, UDP conntrack 잔존 대응 (§3.2) |
| 20 | 생성된 비밀 정보 관리 | 정의 없음 | 키·CA·피어 설정·감사 로그를 저장소에서 제외하고, 키와 CA는 설치마다 새로 생성 (§12.3) |

## 2. 목표와 비목표

핵심 목표는 VPN 사용자의 가용성을 해치지 않으면서, 관심 트래픽만 평문 수준으로 감사·제어하는 것이다.

### 2.1 목표

- G1. Full-Tunnel WireGuard 트래픽 전량을 VPN 서버에서 수신·중계한다.
- G2. HTTP/1.1, HTTP/2(h2, h2c)를 평문 수준으로 관찰·변조·차단한다.
- G3. Root CA를 신뢰하는 단말에서 TLS 트래픽을 인증서 경고 없이 복호화한다.
- G4. 미지원·복호화 불가 트래픽은 passthrough로 정상 동작을 보장한다.
- G5. 새 프로토콜을 핸들러 추가만으로 지원할 수 있는 확장 구조를 갖춘다.
- G6. 정책 검증, dry-run 등으로 운영 중 설정 실수를 사전에 막는다.

### 2.2 비목표

- VPN 클라이언트 앱 개발 (공식 WireGuard 클라이언트 사용)
- 인증서 피닝, mTLS, ECH 트래픽의 복호화 (원리상 불가하므로 bypass 처리)
- SSH 공개키 인증의 중계 (원리상 불가하므로 범위 외)
- 사용자 계정·IdP 연동, 멀티 노드 HA와 수평 확장

## 3. 시스템 아키텍처

프록시는 WireGuard 종단, 세션 재구성, 프로토콜 탐지, 핸들러, 정책·감사, 이그레스로 이어지는 단일 파이프라인이다. WireGuard 구현은 평가 환경 이식성을 위해 userspace 방식을 권장한다.

```
VPN 클라이언트 (공식 WireGuard 앱)
   │  UDP <WG_PORT>, 암호화된 IP 패킷 (Full-Tunnel)
   ▼
[1] WireGuard 종단        출발지 터널 IP로 피어 식별 (§6.1)
   ▼
[2] 세션 재구성            피어 간 격리·내부망 보호 적용 (§5)
   │   ├─ DNS (10.13.13.1:53) ─▶ 터널 리졸버 (§5)
   │   └─ UDP · ICMP ─────────▶ passthrough, QUIC은 quic_mode에 따름 (§7)
   ▼  TCP
[3] 프로토콜 탐지 (§6.2) ◀───────────────────┐
   │   ├─ TLS ────────────▶ TLS 종단 (§8) ───┘ 복호화한 평문을 다시 판별
   │   ├─ HTTP/1.1 · h2c ──▶ HTTP 핸들러 (§9.1)
   │   ├─ MySQL ──────────▶ MySQL 핸들러 (§9.2)
   │   ├─ SSH ────────────▶ SSH 핸들러 (§9.3)
   │   └─ 미식별 · bypass ──▶ passthrough (§7)
   ▼
[4] 정책 평가 · 감사 로그 (§10, §11)    어느 경로든 공통
   ▼
[5] 이그레스              NAT 또는 프록시 소켓 (§5)
   ▼
업스트림
```

TLS 세션은 TLS 종단에서 복호화된 뒤 탐지기로 돌아가 평문 프로토콜로 다시 판별된다. 어느 핸들러를 거치든 정책 평가와 감사 로그 기록은 공통으로 수행된다.

### 3.1 WireGuard 구현 방식

아래 두 방식과 표 아래의 조합을 허용하되, 선택한 방식과 근거를 README에 적는다.

| 항목 | A. 커널 WireGuard + TPROXY | B. userspace (wireguard-go + gVisor netstack) |
| --- | --- | --- |
| 호스트 커널 의존 | WireGuard 모듈 필요 (Linux 5.6 이상 내장) | 없음 |
| 컨테이너 권한 | NET\_ADMIN (모듈 로드 시 SYS\_MODULE 추가) | 특권 불필요 (ICMP 중계 시 ping 소켓 sysctl 또는 NET\_RAW) |
| 원래 목적지 획득 | TPROXY + `IP_TRANSPARENT` 소켓 | netstack forwarder에서 직접 |
| 이그레스 | iptables MASQUERADE | 프록시가 업스트림에 직접 소켓 연결 |
| 처리 성능 | 높음 | 중간 (Go 단일 프로세스) |
| 평가 환경 이식성 | 호스트 커널에 따라 달라짐 | 높음 (권장) |

WireGuard 구현(커널 모듈, wireguard-go)과 가로채기 방식(커널 netfilter, netstack)은 서로 독립적이다. 따라서 wireguard-go를 TUN 장치로 실행하고 커널 netfilter로 가로채는 조합도 허용한다. 이 조합은 WireGuard 모듈이 필요 없는 대신 `/dev/net/tun`과 NET\_ADMIN이 필요하며, 사전 점검(§12.2)은 모듈 대신 `/dev/net/tun`을 확인한다. 가로채기·이그레스·sysctl·MSS는 방식 A의 요구사항을, 피어 반영과 상태 조회는 방식 B(UAPI)의 요구사항을 따른다. netfilter로 가로챌 때 TCP의 원래 목적지는 TPROXY 대신 REDIRECT와 `SO_ORIGINAL_DST`로 얻어도 된다.

### 3.2 Docker 전제조건

- 평가 호스트: Linux, Docker Engine, Docker Compose v2. 방식 A는 WireGuard 모듈이 있는 커널이 추가로 필요하다.
- `privileged: true`는 쓰지 않고, 필요한 capability만 `cap_add`로 명시한다.
- 방식 A는 `net.ipv4.ip_forward=1`을 compose 파일의 컨테이너 sysctl로 선언한다. `net.ipv6.conf.all.forwarding=1`은 IPv6 완전 지원(§5)을 켤 때만 별도 설정(예: compose 오버레이 파일)으로 선언한다. 커널에서 IPv6를 끈 호스트에서는 이 sysctl을 선언한 것만으로 컨테이너 생성이 실패하므로, 기본 구성에 넣으면 `./run.sh`가 실패한다.
- 호스트에는 WireGuard UDP 포트(`WG_PORT`)만 publish한다. CA 안내 페이지는 터널 내부(10.13.13.1)에서 제공한다. 감사 대상인 모든 VPN 사용자도 터널 안에 있으므로, 관리 화면은 터널 내부 접근만으로 보호되지 않는다. 관리자 인증과 관리자 피어 허용 목록을 함께 적용한다.
- 관리자 피어는 설정 파일의 허용 목록으로 지정한다(기본 peer1). 관리자 비밀번호는 최초 실행 시 생성해 권한 0600 파일로 저장하고(환경변수로 지정 가능), 터미널 출력과 로그에는 비밀번호 대신 파일 경로만 남긴다. 기본으로 제공하는 관리 화면은 읽기 전용 상태 화면이며, 개인키와 인스펙션한 내용은 보여주지 않는다.
- VPN 서버 컨테이너가 재시작되어도 클라이언트는 설정 변경 없이 재연결되어야 한다. Docker 환경에 따라 컨테이너가 내려가 있던 동안 생긴 UDP conntrack 항목이 남아 WireGuard 패킷이 새 컨테이너로 전달되지 않을 수 있고, PersistentKeepalive가 이 항목을 계속 갱신해 스스로 풀리지 않는다. 따라서 run.sh는 기동 후 WG\_PORT의 UDP conntrack 항목을 정리한다(conntrack 도구가 없으면 경고).
- 조건이 맞지 않으면 run.sh 사전 점검이 원인과 조치 방법을 출력하고 종료한다(§12.2).

## 4. 클라이언트 프로비저닝

평가자가 별도 수작업 없이 접속하려면 run.sh가 WireGuard 피어 설정, Root CA, SSH 호스트 키 fingerprint 세 가지를 생성해 제공해야 한다.

### 4.1 WireGuard 피어 설정 배포

- run.sh 최초 실행 시 서버·클라이언트 키쌍과 피어별 PresharedKey를 생성하고, 재실행 시 기존 값을 유지한다(멱등).
- 출력물은 `./clients/peer1.conf`, QR 코드 PNG, 터미널 QR(ANSI)이다. 피어 수는 환경변수 `PEERS`(기본 1)로 지정한다. 터널 대역이 /24이므로 `PEERS`는 1~253이며(10.13.13.2~254), 범위를 벗어나면 run.sh가 거부한다.
- 키, 피어 설정 파일, QR 코드 PNG는 개인키를 담으므로 권한 0600(디렉토리 0700)으로 저장하고, 이미지·로그·관리 화면에 개인키를 노출하지 않는다.
- Endpoint는 환경변수 `WG_ENDPOINT`로 지정한다. 미지정 시 호스트 기본 경로 IP를 자동 탐지해 출력에 표시한다.
- 탐지한 IP가 사설 대역(RFC 1918, 100.64.0.0/10)이면 NAT 뒤에 있다고 보고, 공인 IP나 DNS 이름을 `WG_ENDPOINT`로 지정하고 UDP 포트를 포워딩하라고 경고한다. IPv6 Endpoint는 `[주소]:포트` 형식으로 쓴다.
- 리슨 포트는 `WG_PORT`(기본 UDP 51820), 터널 MTU는 `WG_MTU`(기본 1420)로 바꿀 수 있어야 한다. MTU는 언더레이 MTU에서 WireGuard 오버헤드(외부 IPv4 60바이트, IPv6 80바이트)를 뺀 값 이하여야 하며, 예를 들어 언더레이가 1460이면 IPv4 Endpoint로 접속할 때는 1400 이하, IPv6 Endpoint로 접속할 때는 1380 이하로 둔다.

생성되는 피어 설정 파일은 아래 항목을 반드시 포함한다.

```
[Interface]
PrivateKey = <생성된 클라이언트 개인키>
Address = 10.13.13.2/32, fd00:13::2/128
DNS = 10.13.13.1
MTU = <WG_MTU>

[Peer]
PublicKey = <서버 공개키>
PresharedKey = <peer1 PSK>
Endpoint = <WG_ENDPOINT>:<WG_PORT>
AllowedIPs = 0.0.0.0/0, ::/0
PersistentKeepalive = 25
```

서버 측 설정은 cryptokey routing을 따른다. 서버의 각 `[Peer]` AllowedIPs에는 해당 클라이언트의 터널 주소(/32, /128)만 넣는다. 0/0을 넣으면 피어 간 경로가 충돌하고 출발지 주소 검증이 무력화되므로 금지한다.

```
[Interface]
PrivateKey = <서버 개인키>
Address = 10.13.13.1/24, fd00:13::1/64
ListenPort = <WG_PORT>
MTU = <WG_MTU>

[Peer]  # peer1
PublicKey = <peer1 공개키>
PresharedKey = <peer1 PSK>
AllowedIPs = 10.13.13.2/32, fd00:13::2/128
```

- 피어 N의 터널 주소는 10.13.13.(N+1), fd00:13::(N+1)로 고정 할당하고, 재실행 시에도 같은 주소를 유지한다. IPv6 주소의 마지막 부분은 같은 수를 16진수로 쓴다(예: 피어 9는 10.13.13.10, fd00:13::a).
- `PEERS`를 늘리면 기존 피어는 그대로 두고 새 피어만 추가한다. 커널 방식은 `wg syncconf`, userspace 방식은 UAPI로 반영해 기존 세션을 끊지 않는다. `PEERS`를 줄이거나 생략하고 다시 실행해도 기존 피어를 지우지 않는다. 피어의 접근을 없애는 방법은 폐기뿐이다.
- 피어 설정 하나는 단말 한 대에서만 쓴다. 같은 키를 여러 단말이 쓰면 서버가 마지막 패킷의 출발지로 Endpoint를 계속 바꿔 연결이 불안정해지고, 감사 로그에서 사용자를 구분할 수 없다.
- 피어 폐기를 지원한다. 폐기 즉시 서버 설정에서 피어를 제거해 핸드셰이크를 거부하고, 해당 터널 IP로 진행 중인 프록시 세션을 종료한다. WireGuard는 알 수 없는 키에 응답하지 않으므로, 폐기된 클라이언트에는 거부 메시지가 아니라 응답 없는 핸드셰이크 재시도로 보인다.
- 폐기는 run.sh 재실행과 컨테이너 재시작 뒤에도 유지한다(`PEERS` 값과 무관). 폐기한 피어의 설정 파일과 QR 코드는 지운다. 같은 사용자에게 재발급할 때는 새 키쌍과 새 PresharedKey를 생성하고, 터널 주소는 그대로 쓴다.

### 4.2 Root CA 배포

- 최초 실행 시 프록시 전용 Root CA(ECDSA P-256)를 생성한다. 개인키는 권한 0600으로 볼륨에 저장하고 외부로 노출하지 않는다.
- `./certs/proxy-root-ca.crt`(PEM)와 `.cer`(DER) 두 형식으로 제공한다.
- 터널 내부에서 `http://10.13.13.1`에 접속하면 CA 다운로드와 OS별(Windows, macOS, iOS, Android, Linux) 설치 안내 페이지를 제공한다.
- "경고 없는 TLS" 수용 기준은 평가 단말의 신뢰 저장소에 이 CA가 설치된 상태를 전제로 한다.

### 4.3 SSH 호스트 키 기준

- 프록시는 고정된 단일 Ed25519 호스트 키를 사용하며, 재시작 후에도 유지한다. 어느 서버에 접속하든 사용자가 확인할 fingerprint는 하나다.
- SSH 클라이언트는 호스트 키를 접속 대상(호스트·포트)별로 저장하므로, 호스트 키 확인 창은 대상 서버마다 처음 접속할 때 한 번씩 뜬다. PuTTY 등이 띄우는 이 확인 창은 정상 동작으로 보며, "오류"로 판정하지 않는다.
- 호스트 키 fingerprint를 run.sh 출력과 CA 안내 페이지에 공개한다.
- 실서버 키를 이미 known\_hosts에 저장한 단말은 키 불일치 경고가 뜬다. 평가 전 해당 항목 삭제를 안내한다.
- 프록시는 업스트림 호스트 키를 TOFU 방식으로 기록하고, 키가 바뀌면 경고를 로깅한다(정책으로 차단 가능).

## 5. Full-Tunnel 네트워크 요구사항

모든 클라이언트 트래픽은 `AllowedIPs = 0.0.0.0/0, ::/0`으로 터널에 들어와야 하며, IPv6·DNS를 포함해 터널 밖으로 새는 트래픽이 없어야 한다.

| 항목 | 요구사항 | 필수 여부 |
| --- | --- | --- |
| AllowedIPs | IPv4, IPv6 모두 0/0으로 라우팅 | 필수 |
| IPv6 (최소) | 터널 내 IPv6 연결을 즉시 거부(TCP RST 또는 ICMPv6 unreachable)해 클라이언트가 IPv4로 빠르게 폴백하게 함 | 필수 |
| IPv6 (완전) | ULA 주소 할당 + NAT66으로 IPv6 중계와 인스펙션. Docker 네트워크의 IPv6 활성화(`enable_ipv6`)와 호스트의 IPv6 이그레스가 전제이며, 없으면 최소 방식으로 동작 | 우대 |
| DNS | 서버가 터널 내부 리졸버(10.13.13.1:53)를 제공하고, 업스트림 리졸버는 설정으로 지정 | 필수 |
| DNS 로깅 | 질의·응답을 로깅하고, 응답 IP와 도메인 매핑을 §6.3 호스트 식별에 사용 | 필수 |
| NAT 이그레스 | 커널 방식은 MASQUERADE, userspace 방식은 프록시 소켓으로 업스트림 연결 | 필수 |
| 피어 간 격리 | 터널 대역(10.13.13.0/24, fd00:13::/64) 안에서 클라이언트끼리의 직접 통신을 기본 차단 | 필수 |
| 내부망 보호 | 터널에서 VPN 호스트, Docker 내부 네트워크, 그 밖의 사설·CGNAT·링크 로컬·ULA 대역(VPN 서버 쪽 LAN 포함), 클라우드 메타데이터(169.254.169.254 등)로의 접근을 기본 차단. 10.13.13.1의 DNS·CA 안내 페이지, 관리자 피어의 관리 화면 접근, 허용 목록에 등록한 내부 대상(예: compose에 포함한 테스트 서버, LAN의 MySQL·SSH 서버)만 예외. 클라우드 메타데이터는 허용 목록으로도 열 수 없다 | 필수 |
| MTU | 기본 1420(`WG_MTU`로 변경, §4.1), IPv6 최소값 1280 이상 보장 | 필수 |
| MSS | 커널 방식은 포워딩(passthrough) 트래픽에 `clamp-mss-to-pmtu` 적용. 프록시가 종단하는 연결은 wg0 또는 netstack NIC의 MTU를 터널 MTU와 같게 두어 MSS가 자동으로 맞춰지게 함 | 필수 |

- DoH/DoT는 따로 구분하지 않고 일반 TLS와 같게 처리한다(§6.2, §8). DoH는 복호화하기 전에는 일반 HTTPS와 구분할 수 없기 때문이다. 터널 리졸버를 거치지 않으므로 DNS 로깅과 DNS 매핑에는 잡히지 않고, 호스트 식별은 TLS SNI에 의존한다. 클라이언트가 프록시 인증서를 받아들이지 않으면 §7.2의 자동 bypass가 적용된다.
- 클라이언트가 터널 리졸버 대신 다른 리졸버(예: 8.8.8.8:53)로 직접 보내는 DNS는 가로채지 않고 일반 UDP·TCP 트래픽으로 passthrough하며 메타데이터만 로깅한다. 터널을 거치므로 누수는 아니지만, 질의 내용은 로깅되지 않고 호스트 식별은 TLS SNI에 의존한다.
- MTU/MSS 미설정 시 TLS 핸드셰이크나 대용량 응답이 멈추는 문제가 흔하므로, 10MB 이상 다운로드를 수용 기준(§13)에 포함한다.
- Kill switch는 클라이언트 영역이다. Windows 공식 클라이언트의 "Block untunneled traffic" 옵션 사용을 안내한다.

## 6. 트래픽 가로채기와 식별

프록시는 IP 패킷을 TCP/UDP 세션으로 재구성하고, 포트가 아닌 콘텐츠로 프로토콜을 판별하며, 호스트는 SNI·Host·DNS 매핑으로 식별한다.

### 6.1 세션 재구성

- 커널 방식: iptables/nftables TPROXY로 트래픽을 로컬 리스너에 넘기고, `IP_TRANSPARENT` 소켓으로 원래 목적지 IP:Port를 얻는다. TCP는 REDIRECT와 `SO_ORIGINAL_DST`로 대신할 수 있다(§3.1).
- userspace 방식: gVisor netstack의 TCP/UDP forwarder에서 원래 목적지를 직접 얻는다.
- 모든 세션에 Flow ID를 부여한다. 구성 요소는 피어 공개키, 출발지 IP:Port, 목적지 IP:Port, L4 프로토콜, 시작 시각이다. 패킷에는 피어 정보가 없으므로, 출발지 터널 IP를 서버의 피어별 AllowedIPs 표(cryptokey routing)에 대조해 피어 공개키를 얻는다. WireGuard는 피어마다 허용된 출발지 주소만 받아들이므로 이 매핑은 신뢰할 수 있다.

### 6.2 콘텐츠 기반 프로토콜 탐지

서비스가 비표준 포트에서 동작할 수 있으므로, 포트(80, 443, 3306, 22)는 탐지 우선순위 힌트로만 쓴다.

| 판별 신호 | 판별 결과 | 처리 |
| --- | --- | --- |
| 클라이언트 첫 바이트 `0x16 0x03` (TLS ClientHello) | TLS | SNI, ALPN 추출 후 §8로 |
| HTTP 메서드 토큰 (` GET  `, ` POST  ` 등) | HTTP/1.1 | HTTP 핸들러 (h2c Upgrade 포함) |
| `PRI * HTTP/2.0` 프리페이스 | h2c (prior knowledge) | HTTP/2 핸들러 |
| `SSH-2.0-` 배너 | SSH | SSH 핸들러 |
| 클라이언트 무응답 후 서버 첫 패킷이 MySQL Handshake v10 | MySQL | MySQL 핸들러 |
| 그 외 | 미식별 | passthrough |

- MySQL처럼 서버가 먼저 말하는 프로토콜을 위해, 클라이언트 첫 데이터를 짧게(기본 300ms) 기다린 뒤 업스트림 첫 바이트로 판별한다.
- 탐지 실패·타임아웃 시 즉시 passthrough로 전환하고, 이미 읽은 바이트는 replay 버퍼로 손실 없이 전달한다.

### 6.3 호스트 식별

- 우선순위: TLS SNI > HTTP `Host`/`:authority` > 피어별 DNS 응답 매핑(TTL 준수) > 목적지 IP.
- SNI와 Host가 다르면(도메인 프론팅) 경고를 로깅하고, 정책은 Host 기준으로 적용한다. 불일치 자체를 차단하는 옵션도 제공한다.

### 6.4 인스펙션 대상 선별

- 대상 규칙은 목적지 CIDR, 포트, 도메인(와일드카드), 프로토콜 조합으로 정의한다.
- 대상이 아닌 트래픽은 passthrough로 처리하되 메타데이터는 로깅한다.

## 7. Passthrough 요구사항

Full-Tunnel에서는 TCP뿐 아니라 UDP, ICMP, QUIC도 모두 터널로 들어오므로, 인스펙션하지 않는 모든 트래픽이 원래대로 동작해야 한다.

| 대상 | 처리 방식 |
| --- | --- |
| 미식별 TCP | 양방향 바이트 그대로 중계 |
| UDP (터널 리졸버로 가는 DNS 제외) | 5-tuple 단위 세션으로 중계, 유휴 타임아웃 기본 60초 |
| ICMP / ICMPv6 | echo 요청·응답 중계(ping 동작), PMTUD용 "Fragmentation Needed"/"Packet Too Big" 전달 |
| QUIC (UDP/443) | 설정값 `quic_mode`에 따라 처리 (아래) |
| 복호화 불가 TLS | 자동·수동 bypass 목록에 따라 passthrough (아래) |

### 7.1 QUIC 처리 모드

HTTP/3 미지원 구현에서 QUIC을 그대로 통과시키면 브라우저 트래픽 상당수가 인스펙션을 우회한다. 따라서 처리 방식을 설정으로 노출한다.

- `passthrough`: QUIC을 그대로 중계한다. 가용성은 최대, 감사 범위는 최소다.
- `block_for_fallback`: UDP/443을 차단해 브라우저가 TCP 기반 h2로 폴백하게 만든다. 패킷을 조용히 버리면 클라이언트가 QUIC 타임아웃까지 기다리므로 ICMP unreachable로 즉시 거부한다. 또 HTTP 응답의 `Alt-Svc` 헤더(h3 광고)를 제거해 브라우저가 QUIC을 다시 시도하지 않게 한다.
- `inspect`: QUIC을 종단해 HTTP/3를 인스펙션한다(우대).

### 7.2 복호화 불가 TLS 예외

- 다음 경우 해당 (피어, SNI) 조합을 자동 bypass 목록에 1시간 등록하고, 다음 연결부터 passthrough로 처리한다.
  - 클라이언트가 위조 인증서를 거부함 (`unknown_ca`, `bad_certificate` alert): 인증서 피닝 앱
  - 업스트림이 CertificateRequest를 보냄: mTLS
  - 클라이언트가 핸드셰이크를 `ech_required` alert로 거부함: ECH 사용 클라이언트. 프록시는 안쪽 ClientHello를 복호화할 수 없어 바깥 SNI(public_name)로 종단하므로, 실제로 ECH를 쓰던 클라이언트는 핸드셰이크를 마친 뒤 이 alert를 보내고 끊는다. 등록 키의 SNI는 바깥 SNI다. 브라우저는 ECH를 쓰지 않을 때도 GREASE ECH 확장을 보내므로, ClientHello에 ECH 확장이 있다는 것만으로는 등록하지 않는다.
- 자동 bypass가 인스펙션과 정책을 피하는 수단이 되지 않도록 두 가지 조건을 둔다(§8.1에서 암호 스위트 선택을 막는 것과 같은 이유다).
  - 인증서 거부(`unknown_ca`, `bad_certificate`)는 그 피어가 최근 24시간 안에 프록시 인증서로 핸드셰이크를 마친 적이 있을 때만 등록한다. Root CA를 설치하지 않은 단말은 모든 사이트에서 같은 alert를 보내므로, 이 조건이 없으면 접속하는 사이트마다 bypass되어 인증서 경고도 없이 감사에서 빠진다. 이런 단말의 거부는 등록하지 않고 CA 미설치로 로깅한다.
  - 차단 규칙이 적용될 수 있는 대상은 자동 bypass 목록에 있어도 passthrough하지 않는다. 클라이언트가 핸드셰이크를 일부러 실패시켜 정책을 피할 수 없어야 한다.
- 수동 bypass 목록(금융, OS 업데이트 도메인 등)을 정책 파일에서 관리한다.
- passthrough·bypass 세션도 5-tuple, SNI, 바이트 수, 지속 시간, bypass 사유를 로깅한다.

## 8. TLS 인스펙션 요구사항

프록시는 §4.2의 Root CA로 SNI별 인증서를 동적 발급해 클라이언트 측 TLS를 종단하고, 업스트림과는 별도 TLS 세션을 맺어 양방향을 평문으로 다룬다.

### 8.1 인증서 발급

- ClientHello의 SNI로 leaf 인증서를 동적 발급하고, SAN에 SNI 값을 넣는다.
- SNI가 없는 연결(IP 직접 접속)은 목적지 IP를 SAN IP로 넣어 발급한다.
- leaf 키는 ECDSA P-256 하나를 재사용하고, 유효기간은 짧게(기본 7일) 둔다. 발급 결과는 LRU 캐시로 재사용한다.
- ECDSA 인증서를 쓸 수 없는 클라이언트(RSA 인증 스위트만 제안)에는 RSA-2048 키 하나를 추가로 두고 그 키의 leaf를 발급한다(유효기간과 캐시는 위와 같다). RSA 키는 처음 필요할 때 만든다. 클라이언트가 암호 스위트를 골라 인스펙션을 피할 수 없게 하기 위해서다. 두 종류의 leaf를 모두 쓸 수 없는 클라이언트만 passthrough하며, 차단 규칙이 적용될 수 있는 대상은 passthrough하지 않는다.

### 8.2 핸드셰이크 순서와 ALPN

1. 클라이언트 ClientHello를 받고 SNI, ALPN 목록을 추출한다.
2. 같은 SNI, ALPN 목록으로 업스트림과 먼저 핸드셰이크한다.
3. 업스트림이 고른 ALPN(h2 또는 http/1.1)을 클라이언트 측 핸드셰이크에 그대로 반영한다.
4. 양측 세션이 성립하면 §9의 프로토콜 핸들러로 넘긴다.

### 8.3 업스트림 인증서 검증

- 업스트림 인증서는 시스템 신뢰 저장소로 검증한다.
- 검증에 실패하면 업스트림에 요청을 보내지 않고, 업스트림의 응답도 클라이언트에 전달하지 않는다. HTTP 연결은 프록시 인증서로 클라이언트 측을 종단한 뒤 검증 실패 사유를 담은 차단 페이지를 보여주고(차단 페이지를 경고 없이 보여주려면 프록시가 발급한 인증서가 필요하다), HTTP가 아닌 연결은 핸드셰이크를 실패시키거나 아무것도 중계하지 않고 닫는다. 프록시가 잘못된 업스트림 인증서를 "세탁"해 정상 연결처럼 보이게 하면 안 되기 때문이다.
- TLS 1.2, 1.3을 지원한다. 1.0, 1.1은 업스트림 연결에서 허용하지 않는다(설정으로 완화 가능).

### 8.4 공통 적용

- MySQL SSLRequest 등 평문 연결 중간에 TLS로 전환하는 프로토콜도 같은 CA와 발급기를 사용한다.
- 복호화가 불가능한 경우의 처리는 §7.2를 따른다.

## 9. 프로토콜별 기능 요구사항

HTTP/1.1과 HTTP/2는 필수, SSE와 WebSocket은 확장, MySQL과 SSH는 권장, HTTP/3는 우대 항목이다.

| 프로토콜 | 우선순위 | 핵심 요구 기능 |
| --- | --- | --- |
| HTTP/1.1 | 필수 | keep-alive, chunked 전송, Upgrade 처리 |
| HTTP/2 (h2, h2c) | 필수 | 스트림 단위 로깅·변조, h2c prior knowledge와 Upgrade 모두 지원 |
| SSE | 확장 | `text/event-stream` 응답을 버퍼링 없이 즉시 플러시 |
| WebSocket | 확장 | HTTP/1.1 Upgrade와 HTTP/2 Extended CONNECT(RFC 8441), 프레임 로깅 |
| MySQL | 권장 | Plain/TLS, mysql\_native\_password, caching\_sha2\_password |
| SSH | 권장 | 패스워드 인증, SFTP, 로컬·원격 포트 포워딩 |
| HTTP/3 | 우대 | QUIC 종단 후 HTTP/3 인스펙션 (§7.1 `inspect` 모드) |

### 9.1 HTTP

- 요청·응답 헤더와 바디를 수정하는 훅을 제공한다. 바디 변경 시 Content-Length를 다시 계산한다.
- gzip, br, zstd로 인코딩된 바디는 로깅용으로 디코딩하되, 전달은 원본 인코딩을 유지한다.
- SSE, 대용량 다운로드 같은 스트리밍 응답은 버퍼링 없이 중계하고, 로깅은 앞부분만 기록한다.
- 클라이언트 측과 업스트림 측 HTTP 버전은 같게 유지하는 것을 기본으로 한다(§8.2 ALPN 반영).

### 9.2 MySQL

- 쿼리 관찰·차단을 위해 COM\_QUERY, COM\_STMT\_PREPARE 패킷을 파싱한다.
- 클라이언트가 SSLRequest를 보내면 클라이언트 측 TLS는 프록시가 종단하고(§8), 업스트림 TLS는 별도로 맺는다.
- caching\_sha2\_password: 업스트림의 scramble을 클라이언트에 그대로 전달해 fast auth를 중계한다. full auth가 필요하면 TLS 위에서는 그대로 전달하고, 평문 연결에서는 프록시 RSA 공개키를 제시한 뒤 복호화해 업스트림 공개키로 다시 암호화한다.
- 클라이언트 capability 플래그를 보존해 DataGrip 등 도구의 초기화 쿼리가 깨지지 않게 한다.

### 9.3 SSH

- 프록시는 클라이언트에게는 SSH 서버, 업스트림에게는 SSH 클라이언트로 동작하는 이중 세션 구조다.
- 패스워드 인증은 클라이언트가 입력한 값으로 업스트림 인증을 중계하고, 실패 시 동일한 실패 응답을 돌려준다.
- 지원 채널: `session`(shell, exec, `sftp` subsystem), `direct-tcpip`(-L), `forwarded-tcpip`(-R). -R은 클라이언트의 `tcpip-forward` 글로벌 요청으로 시작하고, 서버가 `forwarded-tcpip` 채널을 되돌려 연다.
- SFTP 패킷을 파싱해 open, read, write, remove, rename 대상 경로와 바이트 수를 기록한다.
- 업스트림 호스트 키 처리는 §4.3을 따른다.

## 10. 정책 처리

기본 정책은 모든 호스트 허용(Allow) + 전체 감사(Audit)이며, 조건에 맞는 트래픽만 프로토콜 규격에 맞는 응답으로 차단한다.

### 10.1 정책 평가와 운영 안전장치

- 규칙은 위에서 아래로 평가하며, 처음 일치한 규칙을 적용한다. 일치 규칙이 없으면 Allow다.
- 정책 파일(YAML)은 재시작 없이 핫 리로드한다.
- 리로드 전 검증: 문법, 정규식 컴파일, 중복 규칙, 앞선 규칙에 가려 도달할 수 없는 규칙을 검사한다. 검증 실패 시 적용을 거부하고 기존 정책을 유지하며, 오류 위치(파일·줄)를 표시한다.
- 규칙별 `mode: enforce | monitor`를 지원한다. monitor는 차단 없이 "차단되었을 것"만 로깅하는 dry-run이다.
- monitor 규칙은 일치해도 평가를 멈추지 않는다(위의 "처음 일치한 규칙"에서 제외). 기록만 남기고 다음 규칙을 계속 평가하며, 실제 처리는 처음 일치한 enforce 규칙(없으면 Allow)이 정한다. dry-run 규칙을 추가해도 실제 차단 결과가 바뀌지 않아야 하기 때문이다.
- MySQL 규칙이 DataGrip 등 도구의 초기화 쿼리(`SELECT @@version` 등)와 일치하면 검증 단계에서 경고한다.

### 10.2 프로토콜별 차단 조건과 응답

| 프로토콜 | 매치 조건 | 차단 응답 |
| --- | --- | --- |
| HTTP/1.1, HTTP/2 | Method, Host(와일드카드), Path(prefix 또는 정규식) | 302/307 리다이렉트 또는 403 차단 페이지(HTML). HTTP/2는 해당 스트림에만 응답하고 연결은 유지 |
| WebSocket | HTTP와 동일 (Upgrade 요청 기준) | Upgrade 거부 후 403 응답 |
| MySQL | 쿼리 정규식, 명령 종류(DROP, TRUNCATE 등), 대상 서버, 사용자 | ERR\_Packet(예: 오류 코드 1227, SQLSTATE 42000)에 차단 사유를 담아 반환. 연결은 유지 |
| SSH 세션 | 대상 서버, 사용자 | `SSH_MSG_USERAUTH_BANNER`로 차단 사유 표시 후 인증 실패 |
| SSH 채널 | 채널 종류(shell, exec, sftp, direct-tcpip, tcpip-forward), 포워딩 목적지 | 채널 종류에 따라 다름 (아래) |
| 비인스펙션 TLS | SNI, 목적지 | TLS `access_denied` alert |
| 기타 TCP/UDP | 목적지 CIDR, 포트 | TCP RST 또는 ICMP unreachable |

SSH 채널 규칙의 차단 응답은 SSH 프로토콜에서 해당 동작이 어떤 메시지로 오는지에 따라 달라진다.

- `direct-tcpip`(채널 open): `SSH_MSG_CHANNEL_OPEN_FAILURE`(ADMINISTRATIVELY\_PROHIBITED) + 설명 문자열.
- shell, exec, sftp: 이미 열린 `session` 채널 위의 요청이므로 채널 open 실패로 응답할 수 없다. shell과 exec는 stderr 메시지와 exit-status 1로 끝낸다. sftp는 각 SFTP 요청을 사유를 담은 `SSH_FX_PERMISSION_DENIED` 상태로 거부한다.
- `tcpip-forward`(글로벌 요청): `SSH_MSG_REQUEST_FAILURE`. 이 메시지에는 설명 필드가 없으므로 사유는 감사 로그에 남긴다. 서버가 되돌려 여는 `forwarded-tcpip` 채널도 같은 규칙으로 거부한다.

### 10.3 정책 파일 예시

```yaml
version: 1
default: allow
rules:
  - id: block-admin-delete
    protocol: http
    match: { method: [DELETE], host: "*.example.com", path_prefix: "/admin" }
    action: { type: block_page, status: 403 }
    mode: enforce
  - id: redirect-social
    protocol: http
    match: { host: "social.example.net" }
    action: { type: redirect, status: 302, location: "http://10.13.13.1/blocked" }
  - id: no-drop-in-prod
    protocol: mysql
    match: { server: "10.0.5.10:3306", query_regex: "(?i)^\\s*(drop|truncate)\\b" }
    action: { type: deny, message: "정책에 의해 차단된 쿼리입니다" }
    mode: monitor
  - id: no-remote-forward
    protocol: ssh
    match: { channel: [tcpip-forward] }
    action: { type: deny, message: "원격 포트 포워딩은 허용되지 않습니다" }
```

## 11. 로깅 및 감사

모든 세션은 JSON Lines 형식으로 기록하며, passthrough 트래픽도 메타데이터는 빠짐없이 남긴다. 비밀번호·토큰 같은 인증 정보는 평문으로 기록하지 않는다.

### 11.1 공통 필드

`ts`, `flow_id`, `peer`(피어 공개키 또는 별칭), `src`, `dst`, `l4`, `proto`, `host`, `action`(allow, block, monitor, passthrough, bypass), `rule_id`, `bytes_up`, `bytes_down`, `duration_ms`

### 11.2 프로토콜별 필드

| 프로토콜 | 기록 항목 |
| --- | --- |
| HTTP | Method, URL, 상태 코드, 요청·응답 헤더, Content-Type, 바디 앞부분(기본 4KB) |
| WebSocket / SSE | 프레임 opcode·길이·앞부분, SSE 이벤트 이름과 데이터 앞부분 |
| MySQL | 서버 주소, 사용자, DB, 인증 플러그인, TLS 여부, 쿼리 텍스트, 결과(행 수 또는 오류 코드) |
| SSH | 서버, 사용자, 클라이언트 버전, 인증 결과, 채널 종류, exec 명령, SFTP 작업·경로·바이트 수, 포워딩 출발지·목적지 |
| DNS | 질의 이름, 타입, 응답 레코드 |
| Passthrough / bypass | 5-tuple, SNI, 바이트 수, 지속 시간, bypass 사유 |

### 11.3 민감정보와 보존

- `Authorization`, `Cookie`, `Set-Cookie`, 폼의 password 필드, MySQL 인증 응답, SSH 패스워드는 마스킹한다.
- 로그는 `./logs`에 저장하고 `docker logs`에도 동시에 출력한다. 크기 기준 로테이션과 보존 기간을 설정으로 지정한다.

### 11.4 VPN 접속 이벤트

WireGuard에는 세션 개념이 없으므로, 접속과 종료는 핸드셰이크 상태로 판정해 기록한다.

- 기록 항목: 피어 공개키(별칭), 실제 Endpoint IP:Port, 마지막 핸드셰이크 시각, 누적 송수신 바이트.
- 이벤트: 첫 핸드셰이크(접속), Endpoint 변경(로밍), 마지막 핸드셰이크 후 180초 경과(세션 키 만료 시간, 비활성·종료로 판정), 피어 추가·폐기.
- 수집: 커널 방식은 `wg show <인터페이스> dump`를 주기적으로(기본 10초) 조회하고, userspace 방식은 UAPI로 조회한다.
- 같은 피어의 Endpoint가 짧은 간격으로 두 주소 사이를 오가면 설정 공유(§4.1) 의심 경고를 남긴다.

## 12. 개발·실행 환경과 제출물

전체 환경은 Linux 기반 Docker Compose로 구성하며, 프로젝트 루트의 `./run.sh` 한 번 실행으로 VPN 서버와 프록시가 동작하고 접속 정보가 출력되어야 한다.

### 12.1 환경

- 언어: Go (버전은 `go.mod`에 명시)
- 실행: Linux, Docker Engine과 Docker Compose v2
- 평가 호스트 조건은 §3.2를 따른다.
- 공식 WireGuard 클라이언트를 사용하므로, 별도 VPN 클라이언트 프로그램은 제출하지 않는다.

### 12.2 run.sh 동작 계약

1. 사전 점검: Docker·Compose 버전과 UDP 포트 충돌을 확인한다. 커널 WireGuard를 쓰면 WireGuard 모듈을, wireguard-go를 TUN 장치로 쓰면 `/dev/net/tun`을 확인한다(§3.1).
2. 키, Root CA, SSH 호스트 키, 피어 설정을 생성한다. 이미 있으면 재사용한다(멱등).
3. `docker compose up -d --build`로 기동한다.
4. 헬스체크가 통과할 때까지 대기한다(제한 시간 기본 180초).
5. WG\_PORT의 UDP conntrack 항목을 정리한다(§3.2). conntrack 도구가 없으면 경고와 수동 명령을 출력하고 계속한다.
6. 피어 설정 경로, 터미널 QR, CA 파일 경로, SSH 호스트 키 fingerprint, 관리 URL과 관리자 비밀번호 파일 경로를 출력한다.
7. 어느 단계든 실패하면 0이 아닌 종료 코드와 원인·조치 방법을 출력한다.

### 12.3 디렉토리 구조 (예시)

```
.
├── run.sh
├── docker-compose.yml
├── README.md            # 아키텍처, 구현 방식 선택 근거, 평가 방법
├── config/
│   ├── proxy.yaml       # 동작 설정 (quic_mode, 로깅 등)
│   └── policy.yaml      # 접근제어 정책
├── clients/             # run.sh가 생성: peerN.conf, peerN.png
├── certs/               # run.sh가 생성: Root CA 공개 인증서
├── logs/
└── src/                 # Go 소스
```

run.sh가 생성하는 `clients/`, `certs/`, 키 저장 볼륨과 실행 중에 쌓이는 감사 로그 `logs/`는 제출 저장소에 넣지 않는다(`.gitignore`에 등록). 감사 로그에는 복호화한 요청·응답의 일부와 쿼리·명령이 들어 있다. WireGuard 키와 Root CA는 설치마다 새로 생성해야 한다. 저장소에 CA 개인키가 들어가면, 그 저장소를 가진 누구나 해당 CA를 신뢰하는 모든 단말의 TLS를 가로챌 수 있다.

## 13. 수용 기준과 평가 시나리오

아래 19개 시나리오를 모두 통과하면 필수·확장·권장 요구사항(§9)을 충족한 것으로 본다. AC-07은 확장 항목(SSE, WebSocket), AC-11과 AC-12는 권장 항목(MySQL, SSH)의 시나리오이고, 나머지는 필수 요구사항의 시나리오다. 평가 단말에는 §4.2의 Root CA가 설치되어 있어야 한다.

| ID | 시나리오 | 기대 결과 | 관련 절 |
| --- | --- | --- | --- |
| AC-01 | 클린 Linux 호스트에서 `./run.sh` 실행 | 5분 이내 모든 컨테이너 healthy, 피어 설정·QR·CA·fingerprint 출력 | §12.2 |
| AC-02 | 공식 WireGuard 클라이언트에 peer1.conf를 가져와 연결 | 핸드셰이크 성공, 외부에서 보이는 IP가 VPN 서버의 공인 이그레스 IP | §4.1 |
| AC-03 | DNS·IPv6 누수 테스트 | 터널 밖으로 나가는 DNS 질의와 IPv6 트래픽 없음 | §5 |
| AC-04 | HTTPS로 10MB 이상 파일 다운로드 | 중단 없이 완료 (MTU/MSS 정상) | §5 |
| AC-05 | 브라우저로 h2 HTTPS 사이트 접속 | 인증서 경고 없음, URL·헤더·바디 일부가 로깅됨 | §8, §11 |
| AC-06 | `curl --http2-prior-knowledge`로 h2c 서버 요청 | 정상 응답, 스트림 단위 로깅 | §6.2, §9.1 |
| AC-07 | SSE 스트림 구독, WebSocket 에코 테스트 | 이벤트 지연 없이 수신, 프레임 로깅 | §9.1 |
| AC-08 | 인증서 피닝 앱 또는 mTLS 사이트 접속 | 첫 실패 후 자동 bypass, 이후 정상 동작 | §7.2 |
| AC-09 | ping, 비표준 포트의 미식별 TCP, UDP 서비스(NTP 등) 사용 | 모두 정상 동작 (passthrough) | §7 |
| AC-10 | Method+Host+Path HTTP 차단 규칙 적용 | 리다이렉트 또는 차단 페이지, 같은 연결의 다른 요청은 정상 | §10.2 |
| AC-11 | DataGrip으로 MySQL 접속(TLS, caching\_sha2\_password) 후 차단 쿼리 실행 | 연결 유지, 차단 메시지 표시, 다른 쿼리 정상 | §9.2, §10.2 |
| AC-12 | PuTTY 패스워드 로그인, SFTP 전송, -L 포워딩, 차단 대상 채널 열기 | 최초 호스트 키 확인 외 오류 없음, 차단 채널은 메시지와 함께 거부 | §4.3, §9.3, §10.2 |
| AC-13 | 문법 오류가 있는 정책 파일로 리로드 | 적용 거부, 기존 정책 유지, 오류 위치 표시 | §10.1 |
| AC-14 | PEERS=2로 run.sh 재실행 후 peer2 연결 | peer1 세션 유지, peer2 접속 성공, 로그에서 두 피어가 공개키로 구분됨 | §4.1, §6.1 |
| AC-15 | peer1에서 peer2 터널 IP, VPN 호스트, Docker 내부 대역, 169.254.169.254로 접속 시도 | 모두 차단·로깅됨, 10.13.13.1의 DNS와 CA 안내 페이지는 정상 | §5 |
| AC-16 | 일반 피어와 관리자 피어에서 각각 관리 화면 접속 | 일반 피어는 거부, 관리자 피어는 인증 후에만 접근 | §3.2 |
| AC-17 | 사설 IP 호스트에서 WG\_ENDPOINT 없이 run.sh 실행 후, WG\_MTU=1380으로 재실행 | NAT 경고 출력, 키와 터널 주소 유지, 피어 설정의 MTU가 1380으로 바뀜 | §4.1 |
| AC-18 | 클라이언트에서 트래픽 발생 중(예: 지속 ping) VPN 서버 컨테이너 재시작 | 클라이언트 재설정 없이 서버 기동 후 1분 이내 재연결, 접속 이벤트 로그에 재접속 기록 | §3.2, §11.4 |
| AC-19 | 연결 중인 peer2 폐기 | 새 핸드셰이크가 성립하지 않음(클라이언트에는 응답 없는 재시도로 보임), 진행 중 프록시 세션 종료, 폐기 이벤트 로깅, run.sh 재실행 뒤에도 폐기 유지 | §4.1, §11.4 |

## 14. 우대·창의 기능, 리스크와 미결 사항

평가 환경 의존성(커널, UDP 도달성, CA 설치)이 가장 큰 리스크이며, 이 중 CA 설치 절차와 QUIC 기본 모드는 평가 전에 결정이 필요하다.

### 14.1 우대·창의 기능 후보

- HTTP/3(QUIC) 인스펙션 (§7.1 `inspect` 모드)
- 웹 관리 화면 확장(§3.2의 읽기 전용 화면에 더해): 실시간 세션 목록, 로그 검색, 검증 기능이 붙은 정책 편집기
- 정책 시뮬레이터: 과거 로그에 새 정책을 적용했을 때의 결과 미리보기
- SSH 터미널 세션 녹화와 재생
- TLS 키 로그(SSLKEYLOGFILE 형식) 내보내기로 Wireshark 분석 지원
- 피어별(사용자 그룹별) 정책, Prometheus 메트릭

### 14.2 리스크와 미결 사항

| 항목 | 영향 | 대응 또는 결정 필요 사항 |
| --- | --- | --- |
| 평가 단말 Root CA 설치 여부 | "경고 없는 TLS" 기준 불충족. HSTS 적용 사이트는 브라우저가 경고를 무시하고 진행하는 것도 허용하지 않아 접속 자체가 막힘 | 평가 절차에 CA 설치 단계 포함 여부 결정 필요 (미결) |
| QUIC 기본 처리 모드 | `passthrough`면 감사 누락, `block_for_fallback`이면 일부 앱 지연 | `quic_mode` 기본값 결정 필요 (미결) |
| 평가 호스트에 WireGuard 커널 모듈 없음 | 커널 방식 기동 실패 | userspace 방식 권장, 또는 wireguard-go로 자동 폴백 (§3.1) |
| 평가 네트워크에서 UDP 도달 불가 | VPN 연결 불가 | `WG_PORT` 변경 가능, 사전 점검에서 경고 |
| 인증서 피닝 앱·mTLS·ECH | 복호화 불가 (HSTS preload 사이트는 Root CA를 신뢰하는 단말에서 정상 복호화되므로 해당하지 않음) | 자동 bypass + 메타데이터 로깅 (§7.2) |
| SSH 공개키 인증 | 원리상 중계 불가 | 범위 외로 명시, 에이전트 포워딩 연동은 우대 |
| 개인정보·통신비밀 관련 법적 이슈 | 컴플라이언스 위반 가능 | 사용자 고지·동의 절차, 로그 보존 기간과 접근 권한 정책 수립 |
| 평가용 업스트림 도달성 | Full-Tunnel이라 클라이언트 로컬 LAN의 MySQL·SSH 서버도 VPN 서버를 거쳐야 하므로, 서버에서 닿지 않으면 테스트 실패 | 평가 대상 서버를 VPN 서버에서 도달 가능한 곳에 두고, 내부 대상은 내부망 보호 허용 목록에 등록 (§5) |
