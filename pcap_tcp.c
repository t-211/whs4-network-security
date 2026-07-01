#include <arpa/inet.h>
#include <ctype.h>
#include <pcap.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/*
 * tcp_offx2의 상위 4비트에서 TCP Header Length 값을 가져온다.
 * 반환값의 단위는 4 bytes다.
 */
#define TH_OFF(th) (((th)->tcp_offx2 & 0xF0) >> 4)

/* TCP Flag 값 */
#define TH_FIN  0x01
#define TH_SYN  0x02
#define TH_RST  0x04
#define TH_PUSH 0x08
#define TH_ACK  0x10
#define TH_URG  0x20

/*
 * TCP 3-Way Handshake 진행 상태
 *
 * 0 : 아직 SYN을 확인하지 못함
 * 1 : SYN 확인
 * 2 : SYN + ACK 확인
 * 3 : ACK까지 확인하여 연결 수립 완료
 */
int handshake_step = 0;

/*
 * 현재 추적 중인 TCP 연결의 포트 번호
 *
 * 다른 연결의 ACK를 Handshake Step 3으로
 * 잘못 표시하지 않기 위해 사용한다.
 */
unsigned short client_port = 0;
unsigned short server_port = 0;

/*
 * Ethernet Header
 *
 * Destination MAC : 6 bytes
 * Source MAC      : 6 bytes
 * EtherType       : 2 bytes
 */
struct ethernet_header {
    unsigned char ether_dst[6];
    unsigned char ether_src[6];
    unsigned short ether_type;
} __attribute__((packed));

/*
 * IPv4 Header
 *
 * 기본 길이: 20 bytes
 * 옵션 포함 최대 길이: 60 bytes
 */
struct ip_header {
    unsigned char iph_ihl : 4;
    unsigned char iph_ver : 4;

    unsigned char iph_tos;
    unsigned short iph_len;

    unsigned short iph_ident;

    unsigned short iph_flag : 3;
    unsigned short iph_offset : 13;

    unsigned char iph_ttl;
    unsigned char iph_protocol;
    unsigned short iph_checksum;

    struct in_addr iph_src;
    struct in_addr iph_dst;
} __attribute__((packed));

/*
 * TCP Header
 *
 * 기본 길이: 20 bytes
 * 옵션 포함 최대 길이: 60 bytes
 */
struct tcp_header {
    unsigned short tcp_src;
    unsigned short tcp_dst;

    unsigned int tcp_seq;
    unsigned int tcp_ack;

    unsigned char tcp_offx2;
    unsigned char tcp_flags;

    unsigned short tcp_win;
    unsigned short tcp_sum;
    unsigned short tcp_urp;
} __attribute__((packed));

/*
 * MAC 주소를 XX:XX:XX:XX:XX:XX 형식으로 출력한다.
 */
void print_mac(const unsigned char mac[6]) {
    printf("%02X:%02X:%02X:%02X:%02X:%02X",
           mac[0], mac[1], mac[2],
           mac[3], mac[4], mac[5]);
}

/*
 * 캡처한 원본 패킷 데이터를 16진수로 출력한다.
 */
void print_raw_packet(
    const u_char *packet,
    bpf_u_int32 packet_length
) {
    bpf_u_int32 i;

    printf("\n[ Raw Packet Data ]\n");

    for (i = 0; i < packet_length; i++) {
        printf("%02X ", packet[i]);

        if ((i + 1) % 16 == 0) {
            printf("\n");
        }
    }

    if (packet_length % 16 != 0) {
        printf("\n");
    }
}

/*
 * TCP Flag와 Payload를 이용해
 * 현재 패킷이 통신 과정에서 어떤 역할인지 출력한다.
 */
void print_packet_process(
    const struct tcp_header *tcp,
    const unsigned char *payload,
    int payload_len
) {
    unsigned char flags;
    unsigned short src_port;
    unsigned short dst_port;

    flags = tcp->tcp_flags;

    src_port = ntohs(tcp->tcp_src);
    dst_port = ntohs(tcp->tcp_dst);

    printf("\n[ Packet Process ]\n");

    /*
     * SYN만 설정된 패킷
     *
     * 클라이언트가 서버에 TCP 연결을 요청하는
     * 3-Way Handshake 1단계다.
     */
    if ((flags & TH_SYN) && !(flags & TH_ACK)) {
        handshake_step = 1;

        client_port = src_port;
        server_port = dst_port;

        printf("TCP 3-Way Handshake Step 1: SYN\n");
        return;
    }

    /*
     * SYN + ACK 패킷
     *
     * 서버가 연결 요청을 수락하는
     * 3-Way Handshake 2단계다.
     */
    if ((flags & TH_SYN) && (flags & TH_ACK)) {
        if (handshake_step == 1 &&
            src_port == server_port &&
            dst_port == client_port) {
            handshake_step = 2;

            printf("TCP 3-Way Handshake Step 2: SYN + ACK\n");
            return;
        }

        printf("TCP SYN + ACK Packet\n");
        return;
    }

    /*
     * SYN → SYN + ACK 다음에 오는
     * 클라이언트의 ACK는 3-Way Handshake 3단계다.
     *
     * Payload가 없어야 한다.
     * HTTP GET 요청 패킷은 ACK가 있어도 Payload가 있으므로
     * Step 3으로 잘못 분류되지 않는다.
     */
    if ((flags & TH_ACK) &&
        !(flags & TH_SYN) &&
        !(flags & TH_FIN) &&
        !(flags & TH_RST) &&
        payload_len == 0 &&
        handshake_step == 2 &&
        src_port == client_port &&
        dst_port == server_port) {
        handshake_step = 3;

        printf("TCP 3-Way Handshake Step 3: ACK\n");
        return;
    }

    /*
     * RST는 연결을 강제로 종료하는 Flag다.
     */
    if (flags & TH_RST) {
        if (flags & TH_ACK) {
            printf("TCP Connection Reset: RST + ACK\n");
        } else {
            printf("TCP Connection Reset: RST\n");
        }

        return;
    }

    /*
     * FIN + ACK는 TCP 연결 종료 과정에서 사용된다.
     */
    if ((flags & TH_FIN) && (flags & TH_ACK)) {
        printf("TCP Connection Termination: FIN + ACK\n");
        return;
    }

    /*
     * ACK 없이 FIN만 있는 경우다.
     */
    if (flags & TH_FIN) {
        printf("TCP Connection Termination: FIN\n");
        return;
    }

    /*
     * Payload가 존재하면 HTTP 요청 또는 응답인지 확인한다.
     */
    if (payload_len > 0) {
        if (payload_len >= 4 &&
            memcmp(payload, "GET ", 4) == 0) {
            printf("HTTP Request: GET Message\n");
            return;
        }

        if (payload_len >= 5 &&
            memcmp(payload, "HTTP/", 5) == 0) {
            printf("HTTP Response Message\n");
            return;
        }

        printf("TCP Data Transmission: Payload Included\n");
        return;
    }

    /*
     * Handshake 완료 이후의 ACK다.
     *
     * HTTP 요청 또는 응답을 받았다는 확인,
     * 연결 종료 확인 등에 사용될 수 있다.
     */
    if (flags & TH_ACK) {
        printf("TCP Data Acknowledgment: ACK\n");
        return;
    }

    printf("Other TCP Packet\n");
}

/*
 * pcap_loop()가 패킷을 캡처할 때마다 호출하는 콜백 함수다.
 *
 * Ethernet Header
 * → IPv4 Header
 * → TCP Header
 * → HTTP Payload
 *
 * 순서로 패킷을 분석한다.
 */
void got_packet(
    u_char *args,
    const struct pcap_pkthdr *header,
    const u_char *packet
) {
    const struct ethernet_header *ethernet;
    const struct ip_header *ip;
    const struct tcp_header *tcp;

    const unsigned char *payload;

    char src_ip[INET_ADDRSTRLEN];
    char dst_ip[INET_ADDRSTRLEN];

    int ip_header_len;
    int tcp_header_len;
    int payload_len;
    int available_payload_len;
    int print_payload_len;

    int i;

    (void)args;

    /*
     * Ethernet Header보다 짧은 패킷은 분석할 수 없다.
     */
    if (header->caplen < sizeof(struct ethernet_header)) {
        return;
    }

    ethernet = (const struct ethernet_header *)packet;

    /*
     * EtherType 0x0800은 IPv4를 의미한다.
     */
    if (ntohs(ethernet->ether_type) != 0x0800) {
        return;
    }

    /*
     * IPv4 기본 헤더는 최소 20 bytes다.
     */
    if (header->caplen <
        sizeof(struct ethernet_header) + 20) {
        return;
    }

    /*
     * Ethernet Header 바로 뒤가 IP Header 시작 위치다.
     */
    ip = (const struct ip_header *)(
        packet + sizeof(struct ethernet_header)
    );

    /*
     * IPv4인지 확인한다.
     */
    if (ip->iph_ver != 4) {
        return;
    }

    /*
     * IHL의 단위는 4 bytes다.
     *
     * 예:
     * IHL = 5
     * IP Header Length = 5 × 4 = 20 bytes
     */
    ip_header_len = ip->iph_ihl * 4;

    if (ip_header_len < 20 ||
        header->caplen <
        sizeof(struct ethernet_header) + ip_header_len) {
        return;
    }

    /*
     * TCP 패킷만 분석한다.
     */
    if (ip->iph_protocol != IPPROTO_TCP) {
        return;
    }

    /*
     * TCP 기본 헤더는 최소 20 bytes다.
     */
    if (header->caplen <
        sizeof(struct ethernet_header)
        + ip_header_len
        + 20) {
        return;
    }

    /*
     * IP Header 바로 뒤가 TCP Header 시작 위치다.
     */
    tcp = (const struct tcp_header *)(
        packet
        + sizeof(struct ethernet_header)
        + ip_header_len
    );

    /*
     * TCP Header Length 계산
     */
    tcp_header_len = TH_OFF(tcp) * 4;

    if (tcp_header_len < 20 ||
        header->caplen <
        sizeof(struct ethernet_header)
        + ip_header_len
        + tcp_header_len) {
        return;
    }

    /*
     * IP 전체 길이
     * = IP Header + TCP Header + TCP Payload
     *
     * Ethernet Header는 포함되지 않는다.
     */
    payload_len = ntohs(ip->iph_len)
                - ip_header_len
                - tcp_header_len;

    /*
     * TCP Header 바로 뒤가 HTTP Message 시작 위치다.
     */
    payload = packet
            + sizeof(struct ethernet_header)
            + ip_header_len
            + tcp_header_len;

    /*
     * 실제 캡처된 데이터에 남아 있는
     * Payload 길이를 계산한다.
     */
    available_payload_len = header->caplen
                          - sizeof(struct ethernet_header)
                          - ip_header_len
                          - tcp_header_len;

    /*
     * IP 헤더에서 계산한 Payload 길이와
     * 실제 캡처된 Payload 길이 중 작은 값을 사용한다.
     */
    if (payload_len > 0 && available_payload_len > 0) {
        if (payload_len < available_payload_len) {
            print_payload_len = payload_len;
        } else {
            print_payload_len = available_payload_len;
        }
    } else {
        print_payload_len = 0;
    }

    /*
     * 이진 IP 주소를 사람이 읽는 문자열로 변환한다.
     */
    inet_ntop(AF_INET, &ip->iph_src, src_ip, INET_ADDRSTRLEN);
    inet_ntop(AF_INET, &ip->iph_dst, dst_ip, INET_ADDRSTRLEN);

    printf("\n========== Packet Information ==========\n");

    print_packet_process(tcp, payload, print_payload_len);

    printf("\n[ Ethernet Header ]\n");

    printf("Source MAC      : ");
    print_mac(ethernet->ether_src);
    printf("\n");

    printf("Destination MAC : ");
    print_mac(ethernet->ether_dst);
    printf("\n");

    printf("\n[ IP Header ]\n");

    printf("Source IP       : %s\n", src_ip);
    printf("Destination IP  : %s\n", dst_ip);

    printf("\n[ TCP Header ]\n");

    printf("Source Port     : %hu\n",
           ntohs(tcp->tcp_src));

    printf("Destination Port: %hu\n",
           ntohs(tcp->tcp_dst));

    printf("\n[ Header Length ]\n");

    printf("Ethernet Header : %zu bytes\n",
           sizeof(struct ethernet_header));

    printf("IP Header       : %d bytes\n",
           ip_header_len);

    printf("TCP Header      : %d bytes\n",
           tcp_header_len);

    printf("HTTP Payload    : %d bytes\n",
           print_payload_len);

    printf("\n[ HTTP Message ]\n");

    if (print_payload_len <= 0) {
        printf("No TCP Payload in this packet.\n");
    } else {
        /*
         * 사람이 읽을 수 있는 문자와
         * 줄바꿈 문자만 출력한다.
         */
        for (i = 0; i < print_payload_len; i++) {
            if (isprint((unsigned char)payload[i]) ||
                payload[i] == '\n' ||
                payload[i] == '\r' ||
                payload[i] == '\t') {
                putchar(payload[i]);
            }
        }

        printf("\n");
    }

    /*
     * Payload 유무와 관계없이
     * 원본 패킷 데이터를 출력한다.
     */
    print_raw_packet(packet, header->caplen);
}

/*
 * 프로그램 실행 흐름을 담당한다.
 *
 * 인터페이스 열기
 * → 필터 컴파일
 * → 필터 적용
 * → pcap_loop()로 패킷 캡처
 */
int main(void) {
    pcap_t *handle;

    char errbuf[PCAP_ERRBUF_SIZE];
    char filter_exp[] = "tcp port 80";

    struct bpf_program fp;

    bpf_u_int32 net = 0;
    bpf_u_int32 mask = 0;

    /*
     * 현재 WSL 환경의 네트워크 인터페이스 이름
     */
    const char *device_name = "eth0";

    /*
     * 인터페이스의 네트워크 주소와 서브넷 마스크를 가져온다.
     */
    if (pcap_lookupnet(device_name, &net, &mask, errbuf) == -1) {
        fprintf(stderr,
                "Could not get network information: %s\n",
                errbuf);

        net = 0;
        mask = 0;
    }

    /*
     * 실시간 패킷 캡처를 시작한다.
     */
    handle = pcap_open_live(
        device_name,
        BUFSIZ,
        1,
        1000,
        errbuf
    );

    if (handle == NULL) {
        fprintf(stderr,
                "Could not open device: %s\n",
                errbuf);

        return EXIT_FAILURE;
    }

    /*
     * TCP 80번 포트 패킷만 받도록
     * BPF 필터를 컴파일한다.
     */
    if (pcap_compile(
            handle,
            &fp,
            filter_exp,
            0,
            mask
        ) == -1) {
        fprintf(stderr,
                "Could not compile filter: %s\n",
                pcap_geterr(handle));

        pcap_close(handle);
        return EXIT_FAILURE;
    }

    /*
     * 컴파일한 BPF 필터를 캡처에 적용한다.
     */
    if (pcap_setfilter(handle, &fp) == -1) {
        fprintf(stderr,
                "Could not set filter: %s\n",
                pcap_geterr(handle));

        pcap_freecode(&fp);
        pcap_close(handle);

        return EXIT_FAILURE;
    }

    printf("Capturing TCP port 80 packets on %s...\n",
           device_name);

    printf("Stop the program with Ctrl + C.\n");

    /*
     * -1은 사용자가 종료할 때까지
     * 계속 패킷을 캡처한다는 뜻이다.
     */
    pcap_loop(
        handle,
        -1,
        got_packet,
        NULL
    );

    pcap_freecode(&fp);
    pcap_close(handle);

    return EXIT_SUCCESS;
}
