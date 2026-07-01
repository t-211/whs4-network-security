# PCAP Programming

## 1. 프로그램 설명

본 프로그램은 C 언어와 libpcap 라이브러리를 사용하여 네트워크 패킷을 캡처하고 분석하는 프로그램입니다.

프로그램은 지정한 네트워크 인터페이스에서 TCP 80번 포트를 사용하는 패킷을 캡처합니다. 

캡처된 패킷에서 Ethernet Header, IPv4 Header, TCP Header 정보를 분석하여 출력합니다.

출력되는 정보는 다음과 같습니다.

- Ethernet Header
  - 출발지 MAC 주소
  - 목적지 MAC 주소
  - EtherType

- IPv4 Header
  - 출발지 IP 주소
  - 목적지 IP 주소
  - IP Header Length
  - Protocol

- TCP Header
  - 출발지 포트 번호
  - 목적지 포트 번호
  - TCP Header Length
  - TCP Flag

- TCP Payload
  - HTTP GET 요청 메시지
  - HTTP 응답 메시지
  - Payload 길이

또한 TCP 연결 수립 과정인 3-Way Handshake의 SYN, SYN + ACK, ACK 패킷과 TCP 연결 종료 과정의 FIN, ACK 패킷을 확인할 수 있습니다.

프로그램은 `tcp port 80` BPF 필터를 사용하므로 TCP 80번 포트를 사용하는 평문 HTTP 통신만 캡처합니다.

 UDP 패킷과 HTTPS처럼 암호화된 HTTP Payload는 분석 대상에서 제외됩니다.

---

## 2. 프로그램 실행에 필요한 것

프로그램 실행을 위해 다음 환경과 도구가 필요합니다.

- C 컴파일러(GCC 등)
- libpcap 라이브러리
- 패킷을 캡처할 수 있는 네트워크 인터페이스
- 관리자 권한 또는 패킷 캡처 권한
- HTTP 요청을 발생시키기 위한 curl 등의 도구

네트워크 인터페이스 이름은 실행 환경마다 다를 수 있습니다.

본 실습에서는 WSL Ubuntu 환경의 `eth0` 인터페이스를 사용했습니다.

다른 환경에서는 네트워크 구성에 따라 다음과 같은 인터페이스 이름을 사용할 수 있습니다.

```text
eth0
ens33
enp0s3
wlan0
```

따라서 프로그램의 인터페이스 설정 부분에서 현재 환경에 맞는 인터페이스 이름으로 변경해야 합니다.

```c
char *dev = "eth0";
```

예를 들어 VMware 환경에서 인터페이스 이름이 `ens33`이라면 다음과 같이 변경합니다.

```c
char *dev = "ens33";
```

현재 시스템에서 사용 가능한 네트워크 인터페이스는 아래 명령어로 확인할 수 있습니다.

```bash
ip addr
```

---

## 3. 설치 및 실행 방법

### 3-1. 필요한 패키지 설치

GCC, libpcap 개발 라이브러리, curl이 설치되어 있지 않은 경우 아래 명령어를 실행합니다.

```bash
sudo apt update
sudo apt install gcc libpcap-dev curl
```

### 3-2. 프로그램 컴파일

다음 명령어로 `pcap_tcp.c` 파일을 컴파일합니다.

```bash
gcc -g -Wall -Wextra -o pcap_tcp pcap_tcp.c -lpcap
```

컴파일이 완료되면 `pcap_tcp` 실행 파일이 생성됩니다.

### 3-4. 패킷 캡처 프로그램 실행

패킷 캡처 권한이 필요하므로 `sudo`를 사용하여 프로그램을 실행합니다.

```bash
sudo ./pcap_tcp
```

프로그램은 코드에 설정된 네트워크 인터페이스에서 TCP 80번 포트 패킷을 대기합니다.

본 실습에서는 `eth0` 인터페이스를 사용했습니다.

### 3-5. HTTP 요청 발생

새로운 WSL Ubuntu 터미널을 열고 아래 명령어를 실행합니다.

```bash
curl -v http://google.com
```

위 명령어를 실행하면 TCP 연결 수립 과정과 HTTP GET 요청, HTTP 응답 패킷이 발생합니다.

실행 중인 패킷 캡처 프로그램에서는 다음과 같은 정보를 확인할 수 있습니다.

```text
TCP 3-Way Handshake Step 1: SYN
TCP 3-Way Handshake Step 2: SYN + ACK
TCP 3-Way Handshake Step 3: ACK

HTTP Request: GET Message
GET / HTTP/1.1
Host: google.com

HTTP Response Message
HTTP/1.1 301 Moved Permanently
Location: http://www.google.com/
```
