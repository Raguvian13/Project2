/*
 * client.c - DNS tunneling client
 *
 * Sends two covert messages to the server by hiding them inside DNS queries:
 *   1. "hi"    -> query for  aGk=.apple.com       -> expects "hey!"
 *   2. "hello" -> query for  aGVsbG8=.apple.com   -> expects "hello client"
 *
 * The message is Base64-encoded and placed in the first label of the query
 * name.  The server's reply is carried inside IPv4 "A" records, where every
 * record's four octets are the ASCII codes of four characters of the reply.
 *
 * Build : gcc -Wall -Wextra -o client client.c
 * Run   : ./client
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <time.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <netinet/in.h>

#define SERVER_IP "127.0.0.1"
#define PORT      53
#define BUF_SIZE  512

/* ---------- Base64 encoding ---------- */

static const char b64_table[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/* Encode 'len' bytes of 'in' into NUL-terminated Base64 string 'out'. */
static void base64_encode(const unsigned char *in, int len, char *out)
{
    int i, j = 0;
    for (i = 0; i < len; i += 3) {
        unsigned int a = (unsigned int)in[i];
        unsigned int b = (i + 1 < len) ? (unsigned int)in[i + 1] : 0;
        unsigned int c = (i + 2 < len) ? (unsigned int)in[i + 2] : 0;
        unsigned int triple = (a << 16) | (b << 8) | c;

        out[j++] = b64_table[(triple >> 18) & 0x3F];
        out[j++] = b64_table[(triple >> 12) & 0x3F];
        out[j++] = (i + 1 < len) ? b64_table[(triple >> 6) & 0x3F] : '=';
        out[j++] = (i + 2 < len) ? b64_table[ triple        & 0x3F] : '=';
    }
    out[j] = '\0';
}

/* ---------- DNS helpers ---------- */

/* Skip a (possibly compressed) domain name; return index just past it. */
static int skip_name(const unsigned char *buf, int pos)
{
    for (;;) {
        unsigned char len = buf[pos];
        if (len == 0)                 return pos + 1; /* root label */
        if ((len & 0xC0) == 0xC0)     return pos + 2; /* compression pointer */
        pos += len + 1;
    }
}

/* Build a DNS query for "<b64label>.apple.com".  Returns packet length. */
static int build_query(unsigned char *buf, const char *b64label)
{
    int pos = 0;
    unsigned short id = (unsigned short)(rand() & 0xFFFF);

    /* ---- Header ---- */
    buf[pos++] = (unsigned char)(id >> 8);
    buf[pos++] = (unsigned char)(id & 0xFF);
    buf[pos++] = 0x01; buf[pos++] = 0x00; /* flags: standard query, RD=1 */
    buf[pos++] = 0x00; buf[pos++] = 0x01; /* QDCOUNT = 1 */
    buf[pos++] = 0x00; buf[pos++] = 0x00; /* ANCOUNT = 0 */
    buf[pos++] = 0x00; buf[pos++] = 0x00; /* NSCOUNT = 0 */
    buf[pos++] = 0x00; buf[pos++] = 0x00; /* ARCOUNT = 0 */

    /* ---- Question: QNAME = b64label . apple . com . (root) ---- */
    const char *labels[] = { b64label, "apple", "com" };
    for (int i = 0; i < 3; i++) {
        int l = (int)strlen(labels[i]);
        buf[pos++] = (unsigned char)l;
        memcpy(&buf[pos], labels[i], (size_t)l);
        pos += l;
    }
    buf[pos++] = 0x00; /* end of QNAME */

    buf[pos++] = 0x00; buf[pos++] = 0x01; /* QTYPE  = A  */
    buf[pos++] = 0x00; buf[pos++] = 0x01; /* QCLASS = IN */

    return pos;
}

/* Reassemble the reply text from the A records of a DNS response. */
static void parse_response(const unsigned char *buf, char *msg)
{
    int ancount = (buf[6] << 8) | buf[7];
    int pos = 12;

    pos = skip_name(buf, pos); /* question QNAME */
    pos += 4;                  /* QTYPE + QCLASS */

    int m = 0;
    for (int i = 0; i < ancount; i++) {
        pos = skip_name(buf, pos); /* record NAME */
        pos += 2;                  /* TYPE  */
        pos += 2;                  /* CLASS */
        pos += 4;                  /* TTL   */
        int rdlength = (buf[pos] << 8) | buf[pos + 1];
        pos += 2;
        for (int k = 0; k < rdlength; k++) {
            unsigned char ch = buf[pos + k];
            if (ch != 0) msg[m++] = (char)ch; /* skip NUL padding octets */
        }
        pos += rdlength;
    }
    msg[m] = '\0';
}

/* ---------- One query/response exchange ---------- */

static void exchange(int sockfd, struct sockaddr_in *srv, const char *message)
{
    unsigned char query[BUF_SIZE], response[BUF_SIZE];
    char b64[128], reply[256];

    base64_encode((const unsigned char *)message, (int)strlen(message), b64);

    printf("Message to send: %s\n", message);
    printf("Encoded data to send: %s\n", b64);

    int qlen = build_query(query, b64);
    sendto(sockfd, query, (size_t)qlen, 0,
           (struct sockaddr *)srv, sizeof(*srv));

    struct sockaddr_in from;
    socklen_t          flen = sizeof(from);
    ssize_t n = recvfrom(sockfd, response, BUF_SIZE, 0,
                         (struct sockaddr *)&from, &flen);
    if (n < 0) { perror("recvfrom"); return; }

    parse_response(response, reply);
    printf("Decoded message from server: %s\n", reply);
}

/* ---------- Main ---------- */

int main(void)
{
    int sockfd;
    struct sockaddr_in srv;

    srand((unsigned int)time(NULL));

    sockfd = socket(AF_INET, SOCK_DGRAM, 0);
    if (sockfd < 0) { perror("socket"); exit(EXIT_FAILURE); }

    memset(&srv, 0, sizeof(srv));
    srv.sin_family      = AF_INET;
    srv.sin_port        = htons(PORT);
    srv.sin_addr.s_addr = inet_addr(SERVER_IP);

    exchange(sockfd, &srv, "hi");
    exchange(sockfd, &srv, "hello");

    close(sockfd);
    return 0;
}
