/*
 * server.c - DNS tunneling server
 *
 * Listens for DNS queries of the form  <base64>.apple.com
 * 1. Extracts the first label (the Base64-encoded data).
 * 2. Base64-decodes it to recover the hidden message.
 * 3. Picks a covert reply ("hi" -> "hey!", "hello" -> "hello client").
 * 4. Encodes the reply into IPv4 "A" records, 4 ASCII characters per record
 *    (e.g. "hell" -> 104.101.108.108).
 *
 * Build : gcc -Wall -Wextra -o server server.c
 * Run   : sudo ./server        (port 53 requires root privileges)
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <netinet/in.h>

#define PORT     53
#define BUF_SIZE 512

/* ---------- Base64 decoding ---------- */

static int b64_val(char c)
{
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1; /* '=' padding or any non-Base64 byte */
}

/* Decode NUL-terminated Base64 string 'in' into 'out'.  Returns byte count. */
static int base64_decode(const char *in, unsigned char *out)
{
    int len = (int)strlen(in);
    int i, j = 0, val = 0, bits = 0;

    for (i = 0; i < len; i++) {
        if (in[i] == '=')          break;   /* padding -> done */
        int d = b64_val(in[i]);
        if (d < 0)                 continue; /* ignore stray chars */
        val = (val << 6) | d;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out[j++] = (unsigned char)((val >> bits) & 0xFF);
        }
    }
    out[j] = '\0';
    return j;
}

/* ---------- Covert message mapping ---------- */

static const char *get_response(const char *msg)
{
    if (strcmp(msg, "hi")    == 0) return "hey!";
    if (strcmp(msg, "hello") == 0) return "hello client";
    return msg; /* echo anything else so the reply is still well-formed */
}

/* ---------- Main ---------- */

int main(void)
{
    int sockfd;
    struct sockaddr_in server_addr, client_addr;
    socklen_t client_len = sizeof(client_addr);
    unsigned char buffer[BUF_SIZE];

    sockfd = socket(AF_INET, SOCK_DGRAM, 0);
    if (sockfd < 0) { perror("socket"); exit(EXIT_FAILURE); }

    /* Allow the port to be reused immediately on restart. */
    int reuse = 1;
    setsockopt(sockfd, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));

    memset(&server_addr, 0, sizeof(server_addr));
    server_addr.sin_family      = AF_INET;
    server_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK); /* 127.0.0.1 */
    server_addr.sin_port        = htons(PORT);

    if (bind(sockfd, (struct sockaddr *)&server_addr, sizeof(server_addr)) < 0) {
        perror("bind");
        exit(EXIT_FAILURE);
    }

    printf("DNS server listening on port %d...\n", PORT);
    fflush(stdout);

    for (;;) {
        ssize_t n = recvfrom(sockfd, buffer, BUF_SIZE, 0,
                             (struct sockaddr *)&client_addr, &client_len);
        if (n < 12) continue; /* smaller than a DNS header -> ignore */

        /* ---- Parse the question name ---- */
        /* The first label (right after the 12-byte header) is the payload. */
        int first_len = buffer[12];
        if (first_len <= 0 || first_len > 63 || 12 + 1 + first_len > n)
            continue;

        char encoded[64];
        memcpy(encoded, &buffer[13], (size_t)first_len);
        encoded[first_len] = '\0';

        /* Walk every label to locate the terminating 0 byte (end of QNAME). */
        int p = 12;
        while (p < n && buffer[p] != 0)
            p += buffer[p] + 1;
        int qname_end     = p;                 /* the 0 byte */
        int question_end  = qname_end + 1 + 4; /* 0 byte + QTYPE(2) + QCLASS(2) */
        if (question_end > n) continue;

        /* ---- Decode the Base64 payload ---- */
        unsigned char decoded[64];
        base64_decode(encoded, decoded);

        printf("Encoded Query Name: %s\n", encoded);
        printf("Decoded Data: %s\n", decoded);

        /* ---- Choose the covert reply and figure out how many A records ---- */
        const char *reply       = get_response((char *)decoded);
        int         reply_len   = (int)strlen(reply);
        int         num_records = (reply_len + 3) / 4; /* 4 chars per A record */

        /* ---- Build the DNS response ---- */
        unsigned char response[BUF_SIZE];
        int rlen;

        memcpy(response, buffer, (size_t)question_end); /* header + question */
        rlen = question_end;

        /* Header flags: QR=1, copy RD, RA=1, RCODE=0 (NOERROR) */
        response[2] = (unsigned char)(0x80 | (buffer[2] & 0x01));
        response[3] = 0x80;
        /* Section counts */
        response[4] = 0x00; response[5] = 0x01;                        /* QDCOUNT=1 */
        response[6] = (unsigned char)((num_records >> 8) & 0xFF);      /* ANCOUNT   */
        response[7] = (unsigned char)(num_records & 0xFF);
        response[8] = 0x00; response[9]  = 0x00;                       /* NSCOUNT=0 */
        response[10] = 0x00; response[11] = 0x00;                      /* ARCOUNT=0 */

        /* One A record per group of 4 characters. */
        for (int i = 0; i < num_records; i++) {
            response[rlen++] = 0xC0; response[rlen++] = 0x0C; /* name -> offset 12 */
            response[rlen++] = 0x00; response[rlen++] = 0x01; /* TYPE  = A  */
            response[rlen++] = 0x00; response[rlen++] = 0x01; /* CLASS = IN */
            response[rlen++] = 0x00; response[rlen++] = 0x00;
            response[rlen++] = 0x00; response[rlen++] = 0x3C; /* TTL   = 60 */
            response[rlen++] = 0x00; response[rlen++] = 0x04; /* RDLENGTH = 4 */
            for (int k = 0; k < 4; k++) {
                int idx = i * 4 + k;
                response[rlen++] = (idx < reply_len)
                                 ? (unsigned char)reply[idx]
                                 : 0x00; /* pad short final group with 0 */
            }
        }

        sendto(sockfd, response, (size_t)rlen, 0,
               (struct sockaddr *)&client_addr, client_len);

        printf("DNS response sent with message \"%s\" encoded in A records.\n",
               reply);
        fflush(stdout);
    }

    close(sockfd);
    return 0;
}
