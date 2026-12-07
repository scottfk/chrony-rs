/*
 * 20261207 - Created by Claude (claude.ai, Anthropic) - scottfk
 * 20261207 - Added the recv-time timestamp for interleaved requests - Claude - scottfk
 * 20261207 - Added SOCK refclock samples over clknetsim's Unix sockets - Claude - scottfk
 * 20261207 - Added NTS-KE over TLS and NTS extension fields - Claude - scottfk
 * 20261207 - Added an NTS-KE server and an NTS NTP responder - Claude - scottfk
 *
 * ntp-script: a clknetsim node that sends the NTP and command packets of a
 * script to a server and prints every response, for the hostile-packet
 * scenarios of tests/sim/. Run under clknetsim (LD_PRELOAD=clknetsim.so), so
 * its clock, sockets and waits are simulated, the same in the C and Rust runs.
 *
 * Usage: ntp-script SCRIPT
 *
 * The script has one command per line ('#' starts a comment):
 *
 *   to ADDR PORT            where to send (default 192.168.123.1 123)
 *   bind PORT               a new socket bound to PORT (0: any; default 0)
 *   timeout SECONDS         how long to wait for a response (default 1)
 *   wait SECONDS            let simulated time pass
 *   echo TEXT               print TEXT (a label in the output)
 *   new LVM [STRATUM POLL PRECISION]
 *                           start a 48-byte NTP header with these bytes
 *   org|rx|tx TS            set a timestamp: zero, now, last-org, last-rx,
 *                           last-tx (fields of the last response), recv-time
 *                           (when the last response arrived) or 16 hex digits
 *   ef TYPE BODYHEX         append an extension field (length from the body)
 *   raw HEX                 append bytes
 *   trunc N                 cut the packet to N bytes
 *   mac KEYID ALG KEYHEX [LEN]
 *                           append the key ID and the MAC of the packet so far
 *                           (ALG: MD5, SHA1, SHA256, SHA512, AES128), truncated
 *                           to LEN bytes
 *   send [N [INTERVAL]]     send the packet N times (default 1), INTERVAL seconds
 *                           apart (default 0), printing each response or its absence
 *   unix NODE PORT          where to send SOCK refclock samples: the Unix socket
 *                           PORT of NODE (clknetsim numbers a node's bound Unix
 *                           sockets from 1 in the order they're bound)
 *   sock OFFSET PULSE LEAP [DT [MAGIC [LEN [USEC]]]]
 *                           send a SOCK refclock sample (struct sock_sample): the
 *                           time now + DT seconds (default 0), with USEC as its
 *                           microseconds if given, the offset, pulse and leap
 *                           fields, MAGIC (hex, default 534f434b), cut or padded
 *                           with zeros to LEN bytes (default 40, the whole sample)
 *   ke ADDR PORT [HEX...]   an NTS-KE session over TLS 1.3 (ALPN ntske/1, the
 *                           server's certificate not checked): send each HEX as
 *                           one TLS record, read until the server closes, then
 *                           keep the response's cookies and AEAD algorithm and
 *                           the keys exported for it (HEX "-" sends nothing)
 *   uid LEN                 append a Unique Identifier field of LEN bytes
 *   cookie IDX [FLIP]       append a Cookie field with cookie IDX of the last
 *                           NTS-KE response, its byte FLIP inverted if given
 *   placeholder N [LEN]     append N Cookie Placeholder fields of LEN bytes
 *                           (default: the length of cookie 0)
 *   auth [NONCELEN [FLIP [PLAINHEX]]]
 *                           append an NTS Authenticator field: PLAINHEX (default
 *                           none) encrypted with the client-to-server key, the
 *                           packet so far as associated data, a nonce of
 *                           NONCELEN bytes (default 16), the ciphertext's byte
 *                           FLIP inverted if given (-1: none)
 *   ke-serve PORT CERT KEY [HEX...]
 *                           serve one NTS-KE session on PORT (TLS 1.3, ALPN
 *                           ntske/1): read the request (to its end-of-message
 *                           record), send each HEX as one TLS record ("-" sends
 *                           nothing), close, and keep the keys exported for the
 *                           response's AEAD algorithm
 *   ntp-serve [OPTION...]   answer one NTS request on port 123 (bound once) as a
 *                           server with the keys of the last ke-serve: the request's
 *                           unique identifier, then an authenticator with encrypted
 *                           cookies. OPTIONs: cookies=N (default 1), len=N (cookie
 *                           length, default 100), uid=none|bad|short, auth=none|bad,
 *                           nak (a NAK, no authenticator), plain-cookie (an
 *                           unencrypted cookie too), after-auth (a field after the
 *                           authenticator), eef=HEX (an extra encrypted field),
 *                           mode=N, stratum=N, drop (no response)
 *
 * Output: "send LEN HEX", then "recv LEN HEX" or "none" for each packet,
 * "sock LEN HEX" for each SOCK sample, and for an NTS-KE session "ke-send LEN
 * HEX" for each record sent, "ke-recv LEN HEX" for the whole response,
 * "ke-keys ALG LEN C2S S2C" and "ke-cookies N", or "ke-error WHAT"; for a
 * served session "kes-recv LEN HEX" (the request) and "kes-send LEN HEX" (each
 * record sent), or "ke-error WHAT"; and for each NTP request answered "ntps-recv
 * LEN HEX" and "ntps-send LEN HEX" (or "ntps-none" without a request in time).
 */

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <gnutls/gnutls.h>
#include <math.h>
#include <netinet/in.h>
#include <nettle/cmac.h>
#include <nettle/md5.h>
#include <nettle/sha1.h>
#include <nettle/sha2.h>
#include <nettle/siv-cmac.h>
#include <nettle/siv-gcm.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#define MAX_PACKET 1100
#define JAN_1970 2208988800UL

static unsigned char packet[MAX_PACKET];
static int packet_len;
static unsigned char response[MAX_PACKET];
static int response_len;
static struct timespec response_time;
static int sock_fd = -1;
static struct sockaddr_in dest;
static double timeout = 1.0;
static int unix_fd = -1;
static struct sockaddr_un unix_dest;

/* NTS: what the last NTS-KE session negotiated */
#define MAX_KE_MESSAGE 32768
#define MAX_COOKIES 8
#define MAX_COOKIE 256
static unsigned char cookies[MAX_COOKIES][MAX_COOKIE];
static int cookie_lens[MAX_COOKIES];
static int n_cookies;
static int aead = -1;
static unsigned char c2s_key[32], s2c_key[32];
static int ntp_server_fd = -1;
static int nts_key_len;
static unsigned int uid_counter;

/* The SOCK refclock's sample (refclock_sock.c) */
struct sock_sample {
  struct timeval tv;
  double offset;
  int pulse;
  int leap;
  int _pad;
  int magic;
};

static void
die(const char *msg, const char *arg)
{
  fprintf(stderr, "ntp-script: %s%s%s\n", msg, arg ? ": " : "", arg ? arg : "");
  exit(2);
}

static int
hex_to_bytes(const char *hex, unsigned char *out, int max)
{
  int n = 0;
  unsigned int b;

  while (hex[0] && hex[1]) {
    if (n >= max || sscanf(hex, "%2x", &b) != 1)
      die("bad hex", hex);
    out[n++] = b;
    hex += 2;
  }
  if (*hex)
    die("odd hex", hex);
  return n;
}

static void
print_hex(const char *what, const unsigned char *data, int len)
{
  int i;

  printf("%s %d ", what, len);
  for (i = 0; i < len; i++)
    printf("%02x", data[i]);
  printf("\n");
  fflush(stdout);
}

/* A UDP socket bound to the port (0: any) */
static int
bound_socket(int port)
{
  struct sockaddr_in sa;
  int fd;

  fd = socket(AF_INET, SOCK_DGRAM, 0);
  if (fd < 0)
    die("socket() failed", strerror(errno));
  memset(&sa, 0, sizeof (sa));
  sa.sin_family = AF_INET;
  sa.sin_port = htons(port);
  sa.sin_addr.s_addr = htonl(INADDR_ANY);
  if (bind(fd, (struct sockaddr *)&sa, sizeof (sa)) < 0)
    die("bind() failed", strerror(errno));
  return fd;
}

static void
open_socket(int port)
{
  if (sock_fd >= 0)
    close(sock_fd);
  sock_fd = bound_socket(port);
}

/* Wait for `seconds` of simulated time, returning early with 1 if the socket
   is readable */
static int
wait_for(double seconds, int sock)
{
  struct timeval tv;
  fd_set fds;

  tv.tv_sec = (long)seconds;
  tv.tv_usec = (long)((seconds - tv.tv_sec) * 1e6);
  FD_ZERO(&fds);
  if (sock >= 0)
    FD_SET(sock, &fds);
  return select(sock >= 0 ? sock + 1 : 0, &fds, NULL, NULL, &tv) > 0;
}

static void
set_ts(int offset, const char *spec)
{
  struct timespec now;
  uint32_t hi, lo;

  if (!strcmp(spec, "zero")) {
    memset(packet + offset, 0, 8);
  } else if (!strcmp(spec, "now") || !strcmp(spec, "recv-time")) {
    if (spec[0] == 'n')
      clock_gettime(CLOCK_REALTIME, &now);
    else
      now = response_time;
    hi = htonl((uint32_t)(now.tv_sec + JAN_1970));
    lo = htonl((uint32_t)(now.tv_nsec * 4.294967296));
    memcpy(packet + offset, &hi, 4);
    memcpy(packet + offset + 4, &lo, 4);
  } else if (!strcmp(spec, "last-org")) {
    memcpy(packet + offset, response + 24, 8);
  } else if (!strcmp(spec, "last-rx")) {
    memcpy(packet + offset, response + 32, 8);
  } else if (!strcmp(spec, "last-tx")) {
    memcpy(packet + offset, response + 40, 8);
  } else if (strlen(spec) == 16) {
    hex_to_bytes(spec, packet + offset, 8);
  } else {
    die("bad timestamp", spec);
  }
}

static void
add_mac(char *args)
{
  unsigned char key[64], mac[64];
  char alg[16], keyhex[200];
  unsigned int key_id;
  int key_len, mac_len, len = -1;
  uint32_t id;

  if (sscanf(args, "%u %15s %199s %d", &key_id, alg, keyhex, &len) < 3)
    die("bad mac", args);
  key_len = hex_to_bytes(keyhex, key, sizeof (key));

  if (!strcmp(alg, "MD5")) {
    struct md5_ctx c;
    md5_init(&c);
    md5_update(&c, key_len, key);
    md5_update(&c, packet_len, packet);
    md5_digest(&c, MD5_DIGEST_SIZE, mac);
    mac_len = MD5_DIGEST_SIZE;
  } else if (!strcmp(alg, "SHA1")) {
    struct sha1_ctx c;
    sha1_init(&c);
    sha1_update(&c, key_len, key);
    sha1_update(&c, packet_len, packet);
    sha1_digest(&c, SHA1_DIGEST_SIZE, mac);
    mac_len = SHA1_DIGEST_SIZE;
  } else if (!strcmp(alg, "SHA256")) {
    struct sha256_ctx c;
    sha256_init(&c);
    sha256_update(&c, key_len, key);
    sha256_update(&c, packet_len, packet);
    sha256_digest(&c, SHA256_DIGEST_SIZE, mac);
    mac_len = SHA256_DIGEST_SIZE;
  } else if (!strcmp(alg, "SHA512")) {
    struct sha512_ctx c;
    sha512_init(&c);
    sha512_update(&c, key_len, key);
    sha512_update(&c, packet_len, packet);
    sha512_digest(&c, SHA512_DIGEST_SIZE, mac);
    mac_len = SHA512_DIGEST_SIZE;
  } else if (!strcmp(alg, "AES128")) {
    struct cmac_aes128_ctx c;
    if (key_len != 16)
      die("AES128 needs a 16-byte key", keyhex);
    cmac_aes128_set_key(&c, key);
    cmac_aes128_update(&c, packet_len, packet);
    cmac_aes128_digest(&c, CMAC128_DIGEST_SIZE, mac);
    mac_len = CMAC128_DIGEST_SIZE;
  } else {
    die("unknown algorithm", alg);
  }

  if (len >= 0 && len < mac_len)
    mac_len = len;
  if (packet_len + 4 + mac_len > MAX_PACKET)
    die("packet too long", args);

  id = htonl(key_id);
  memcpy(packet + packet_len, &id, 4);
  memcpy(packet + packet_len + 4, mac, mac_len);
  packet_len += 4 + mac_len;
}

static void
send_packet(int count, double interval)
{
  struct sockaddr_in from;
  socklen_t from_len;
  int i, r;

  if (sock_fd < 0)
    open_socket(0);

  for (i = 0; i < count; i++) {
    if (i > 0)
      wait_for(interval, -1);
    print_hex("send", packet, packet_len);
    if (sendto(sock_fd, packet, packet_len, 0, (struct sockaddr *)&dest, sizeof (dest)) < 0)
      die("sendto() failed", strerror(errno));

    if (!wait_for(timeout, sock_fd)) {
      printf("none\n");
      fflush(stdout);
      continue;
    }
    from_len = sizeof (from);
    r = recvfrom(sock_fd, response, sizeof (response), 0, (struct sockaddr *)&from, &from_len);
    if (r < 0)
      die("recvfrom() failed", strerror(errno));
    response_len = r;
    clock_gettime(CLOCK_REALTIME, &response_time);
    print_hex("recv", response, response_len);
  }
}

static void
send_sock_sample(const char *args)
{
  unsigned char buf[sizeof (struct sock_sample) + 16];
  struct sock_sample sample;
  struct timespec now;
  double offset, dt = 0.0, t;
  unsigned int magic = 0x534f434b;
  int pulse, leap, len = sizeof (sample), usec = -1;

  if (sscanf(args, "%lf %d %d %lf %x %d %d", &offset, &pulse, &leap, &dt, &magic, &len, &usec) < 3 ||
      len < 0 || len > (int)sizeof (buf))
    die("bad sock", args);
  if (!unix_dest.sun_path[0])
    die("no unix destination", NULL);

  if (unix_fd < 0) {
    unix_fd = socket(AF_UNIX, SOCK_DGRAM, 0);
    if (unix_fd < 0)
      die("socket() failed", strerror(errno));
  }

  clock_gettime(CLOCK_REALTIME, &now);
  t = now.tv_sec + 1.0e-9 * now.tv_nsec + dt;

  memset(&sample, 0, sizeof (sample));
  sample.tv.tv_sec = (time_t)floor(t);
  sample.tv.tv_usec = usec >= 0 ? usec : (long)((t - floor(t)) * 1e6);
  sample.offset = offset;
  sample.pulse = pulse;
  sample.leap = leap;
  sample.magic = magic;

  memset(buf, 0, sizeof (buf));
  memcpy(buf, &sample, len < (int)sizeof (sample) ? len : (int)sizeof (sample));

  print_hex("sock", buf, len);
  if (sendto(unix_fd, buf, len, 0, (struct sockaddr *)&unix_dest, sizeof (unix_dest)) < 0)
    die("sendto() failed", strerror(errno));
}

/* Wait up to the timeout for the TCP socket to be readable (or writable),
   returning 0 on timeout. (clknetsim's select() fails with EINTR when a
   connection is made, to be called again to see the socket writable.) */
static int
wait_socket(int fd, int write)
{
  struct timeval tv;
  fd_set fds;
  int r;

  tv.tv_sec = (long)timeout;
  tv.tv_usec = (long)((timeout - tv.tv_sec) * 1e6);
  do {
    FD_ZERO(&fds);
    FD_SET(fd, &fds);
    r = select(fd + 1, write ? NULL : &fds, write ? &fds : NULL, NULL, &tv);
  } while (r < 0 && errno == EINTR);
  return r > 0;
}

static void
ke_error(const char *what, int r)
{
  printf("ke-error %s%s%s\n", what, r ? " " : "", r ? gnutls_strerror_name(r) : "");
  fflush(stdout);
}

/* The key length of an AEAD algorithm (AES-SIV-CMAC-256, AES-128-GCM-SIV) */
static int
aead_key_length(int alg)
{
  return alg == 15 ? 32 : alg == 30 ? 16 : 0;
}

/* Export the client-to-server and server-to-client keys of a session for an
   AEAD algorithm */
static void
export_keys(gnutls_session_t session, int alg)
{
  static const unsigned char label[] = "EXPORTER-network-time-security";
  unsigned char context[5] = { 0, 0, alg >> 8, alg, 0 };
  int i;

  aead = alg;
  nts_key_len = aead_key_length(alg);
  if (!nts_key_len)
    return;
  if (gnutls_prf_rfc5705(session, sizeof (label) - 1, (const char *)label, sizeof (context),
                         (const char *)context, nts_key_len, (char *)c2s_key) < 0)
    die("key export failed", NULL);
  context[4] = 1;
  if (gnutls_prf_rfc5705(session, sizeof (label) - 1, (const char *)label, sizeof (context),
                         (const char *)context, nts_key_len, (char *)s2c_key) < 0)
    die("key export failed", NULL);
  printf("ke-keys %d %d ", alg, nts_key_len);
  for (i = 0; i < nts_key_len; i++)
    printf("%02x", c2s_key[i]);
  printf(" ");
  for (i = 0; i < nts_key_len; i++)
    printf("%02x", s2c_key[i]);
  printf("\n");
  fflush(stdout);
}

/* Encrypt with the AEAD algorithm of the keys: the tag, then the ciphertext */
static void
aead_encrypt(const unsigned char *key, const unsigned char *nonce, int nonce_len,
             const unsigned char *ad, int ad_len, const unsigned char *plain, int plain_len,
             unsigned char *out)
{
  if (aead == 15) {
    struct siv_cmac_aes128_ctx ctx;
    siv_cmac_aes128_set_key(&ctx, key);
    siv_cmac_aes128_encrypt_message(&ctx, nonce_len, nonce, ad_len, ad, plain_len + SIV_DIGEST_SIZE,
                                    out, plain);
  } else if (aead == 30) {
    struct aes128_ctx ctx;
    if (nonce_len != SIV_GCM_NONCE_SIZE)
      die("AES-128-GCM-SIV needs a 12-byte nonce", NULL);
    aes128_set_encrypt_key(&ctx, key);
    siv_gcm_aes128_encrypt_message(&ctx, nonce_len, nonce, ad_len, ad,
                                   plain_len + SIV_GCM_DIGEST_SIZE, out, plain);
  } else {
    die("no NTS keys", NULL);
  }
}

/* Parse the NTS-KE response records: the cookies and the AEAD algorithm */
static void
parse_ke_response(const unsigned char *data, int len)
{
  int type, body_len;

  n_cookies = 0;
  aead = -1;
  while (len >= 4) {
    type = (data[0] << 8 | data[1]) & 0x7fff;
    body_len = data[2] << 8 | data[3];
    if (body_len > len - 4)
      break;
    if (type == 5 && n_cookies < MAX_COOKIES && body_len <= MAX_COOKIE) {
      memcpy(cookies[n_cookies], data + 4, body_len);
      cookie_lens[n_cookies++] = body_len;
    } else if (type == 4 && body_len >= 2) {
      aead = data[4] << 8 | data[5];
    }
    data += 4 + body_len;
    len -= 4 + body_len;
  }
}

/* The NTS-KE session of the ke command */
static void
nts_ke(char *args)
{
  static unsigned char buf[MAX_KE_MESSAGE];
  unsigned char *response_buf;
  gnutls_certificate_credentials_t creds;
  gnutls_datum_t alpn = { (unsigned char *)"ntske/1", 7 };
  gnutls_session_t session;
  struct sockaddr_in sa;
  char addr[64], *hex, *save;
  int fd, r, len, n, response_buf_len = 0;
  unsigned int port;

  hex = strtok_r(args, " \t", &save);
  if (!hex || sscanf(hex, "%63s", addr) != 1)
    die("bad ke", args);
  hex = strtok_r(NULL, " \t", &save);
  if (!hex || sscanf(hex, "%u", &port) != 1)
    die("bad ke", args);

  memset(&sa, 0, sizeof (sa));
  sa.sin_family = AF_INET;
  sa.sin_port = htons(port);
  if (inet_pton(AF_INET, addr, &sa.sin_addr) != 1)
    die("bad ke address", addr);

  fd = socket(AF_INET, SOCK_STREAM, 0);
  if (fd < 0)
    die("socket() failed", strerror(errno));
  fcntl(fd, F_SETFL, O_NONBLOCK);
  if (connect(fd, (struct sockaddr *)&sa, sizeof (sa)) < 0 && errno != EINPROGRESS)
    die("connect() failed", strerror(errno));
  if (!wait_socket(fd, 1)) {
    ke_error("connect", 0);
    close(fd);
    return;
  }

  if (gnutls_certificate_allocate_credentials(&creds) < 0 ||
      gnutls_init(&session, GNUTLS_CLIENT | GNUTLS_NONBLOCK) < 0 ||
      gnutls_priority_set_direct(session, "NORMAL:-VERS-ALL:+VERS-TLS1.3", NULL) < 0 ||
      gnutls_credentials_set(session, GNUTLS_CRD_CERTIFICATE, creds) < 0 ||
      gnutls_alpn_set_protocols(session, &alpn, 1, 0) < 0)
    die("gnutls setup failed", NULL);
  gnutls_transport_set_int(session, fd);

  while ((r = gnutls_handshake(session)) < 0) {
    if (gnutls_error_is_fatal(r) || !wait_socket(fd, gnutls_record_get_direction(session))) {
      ke_error("handshake", r);
      goto out;
    }
  }

  while ((hex = strtok_r(NULL, " \t", &save))) {
    len = strcmp(hex, "-") ? hex_to_bytes(hex, buf, sizeof (buf)) : 0;
    if (!len)
      continue;
    print_hex("ke-send", buf, len);
    while ((r = gnutls_record_send(session, buf, len)) < 0) {
      if (gnutls_error_is_fatal(r) || !wait_socket(fd, 1)) {
        ke_error("send", r);
        goto out;
      }
    }
  }

  response_buf = malloc(65536);
  if (!response_buf)
    die("out of memory", NULL);
  while (1) {
    n = gnutls_record_recv(session, response_buf + response_buf_len, 65536 - response_buf_len);
    if (n > 0) {
      response_buf_len += n;
      if (response_buf_len >= 65536)
        break;
      continue;
    }
    if (n == 0)
      break;
    if (n == GNUTLS_E_AGAIN || n == GNUTLS_E_INTERRUPTED) {
      if (!wait_socket(fd, 0)) {
        ke_error("timeout", 0);
        break;
      }
      continue;
    }
    ke_error("recv", n);
    break;
  }
  print_hex("ke-recv", response_buf, response_buf_len);
  parse_ke_response(response_buf, response_buf_len);
  free(response_buf);

  nts_key_len = 0;
  if (aead >= 0)
    export_keys(session, aead);
  printf("ke-cookies %d\n", n_cookies);
  fflush(stdout);

out:
  gnutls_deinit(session);
  gnutls_certificate_free_credentials(creds);
  close(fd);
}

/* Append an extension field */
static void
add_ef(int type, const unsigned char *body, int len)
{
  if (packet_len + 4 + len > MAX_PACKET)
    die("packet too long", NULL);
  packet[packet_len] = type >> 8;
  packet[packet_len + 1] = type;
  packet[packet_len + 2] = (4 + len) >> 8;
  packet[packet_len + 3] = 4 + len;
  memcpy(packet + packet_len + 4, body, len);
  packet_len += 4 + len;
}

/* The NTS Authenticator and Encrypted Extension Fields field */
static void
add_nts_auth(const char *args)
{
  unsigned char body[MAX_PACKET], nonce[64], plain[MAX_PACKET];
  char plain_hex[2 * MAX_PACKET + 1] = "";
  int i, nonce_len = 16, flip = -1, plain_len, ct_len, off;

  if ((*args && sscanf(args, "%d %d %2200s", &nonce_len, &flip, plain_hex) < 1) || nonce_len < 0 ||
      nonce_len > (int)sizeof (nonce))
    die("bad auth", args);
  if (!nts_key_len)
    die("no NTS keys", NULL);
  plain_len = hex_to_bytes(plain_hex, plain, sizeof (plain));
  ct_len = plain_len + 16;

  for (i = 0; i < nonce_len; i++)
    nonce[i] = 0xa0 + i;

  /* Nonce and ciphertext lengths, the padded nonce, the padded ciphertext */
  memset(body, 0, sizeof (body));
  body[0] = nonce_len >> 8;
  body[1] = nonce_len;
  body[2] = ct_len >> 8;
  body[3] = ct_len;
  memcpy(body + 4, nonce, nonce_len);
  off = 4 + (nonce_len + 3) / 4 * 4;
  if (off + ct_len + 4 > (int)sizeof (body))
    die("auth too long", args);

  aead_encrypt(c2s_key, nonce, nonce_len, packet, packet_len, plain, plain_len, body + off);
  if (flip >= 0 && flip < ct_len)
    body[off + flip] ^= 0xff;
  add_ef(0x0404, body, off + (ct_len + 3) / 4 * 4);
}

/* Whether an NTS-KE message is complete: its records up to an end-of-message */
static int
ke_message_complete(const unsigned char *data, int len)
{
  int body_len;

  while (len >= 4) {
    body_len = data[2] << 8 | data[3];
    if (body_len > len - 4)
      return 0;
    if (((data[0] << 8 | data[1]) & 0x7fff) == 0)
      return 1;
    data += 4 + body_len;
    len -= 4 + body_len;
  }
  return 0;
}

/* The NTS-KE session of the ke-serve command */
static void
nts_ke_serve(char *args)
{
  static unsigned char buf[MAX_KE_MESSAGE], request[MAX_KE_MESSAGE];
  gnutls_certificate_credentials_t creds;
  gnutls_datum_t alpn = { (unsigned char *)"ntske/1", 7 };
  gnutls_session_t session;
  struct sockaddr_in sa, peer;
  socklen_t peer_len;
  char *w, *save, *cert, *key;
  int lfd, fd, r, len, request_len = 0, port, one = 1;

  w = strtok_r(args, " \t", &save);
  cert = strtok_r(NULL, " \t", &save);
  key = strtok_r(NULL, " \t", &save);
  if (!w || !cert || !key || (port = atoi(w)) <= 0)
    die("bad ke-serve", args);

  lfd = socket(AF_INET, SOCK_STREAM, 0);
  if (lfd < 0)
    die("socket() failed", strerror(errno));
  setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof (one));
  memset(&sa, 0, sizeof (sa));
  sa.sin_family = AF_INET;
  sa.sin_port = htons(port);
  sa.sin_addr.s_addr = htonl(INADDR_ANY);
  if (bind(lfd, (struct sockaddr *)&sa, sizeof (sa)) < 0 || listen(lfd, 1) < 0)
    die("bind() or listen() failed", strerror(errno));
  if (!wait_socket(lfd, 0)) {
    ke_error("no connection", 0);
    close(lfd);
    return;
  }
  peer_len = sizeof (peer);
  fd = accept(lfd, (struct sockaddr *)&peer, &peer_len);
  close(lfd);
  if (fd < 0)
    die("accept() failed", strerror(errno));
  fcntl(fd, F_SETFL, O_NONBLOCK);

  if (gnutls_certificate_allocate_credentials(&creds) < 0 ||
      gnutls_certificate_set_x509_key_file(creds, cert, key, GNUTLS_X509_FMT_PEM) < 0 ||
      gnutls_init(&session, GNUTLS_SERVER | GNUTLS_NONBLOCK) < 0 ||
      gnutls_priority_set_direct(session, "NORMAL:-VERS-ALL:+VERS-TLS1.3", NULL) < 0 ||
      gnutls_credentials_set(session, GNUTLS_CRD_CERTIFICATE, creds) < 0 ||
      gnutls_alpn_set_protocols(session, &alpn, 1, GNUTLS_ALPN_MANDATORY) < 0)
    die("gnutls setup failed", NULL);
  gnutls_transport_set_int(session, fd);

  while ((r = gnutls_handshake(session)) < 0) {
    if (gnutls_error_is_fatal(r) || !wait_socket(fd, gnutls_record_get_direction(session))) {
      ke_error("handshake", r);
      goto out;
    }
  }

  while (!ke_message_complete(request, request_len)) {
    r = gnutls_record_recv(session, request + request_len, sizeof (request) - request_len);
    if (r > 0) {
      request_len += r;
      continue;
    }
    if (r == GNUTLS_E_AGAIN || r == GNUTLS_E_INTERRUPTED) {
      if (wait_socket(fd, 0))
        continue;
      ke_error("timeout", 0);
    } else if (r < 0) {
      ke_error("recv", r);
    }
    break;
  }
  print_hex("kes-recv", request, request_len);

  while ((w = strtok_r(NULL, " \t", &save))) {
    len = strcmp(w, "-") ? hex_to_bytes(w, buf, sizeof (buf)) : 0;
    if (!len)
      continue;
    print_hex("kes-send", buf, len);
    parse_ke_response(buf, len);
    if (aead >= 0)
      export_keys(session, aead);
    while ((r = gnutls_record_send(session, buf, len)) < 0) {
      if (gnutls_error_is_fatal(r) || !wait_socket(fd, 1)) {
        ke_error("send", r);
        goto out;
      }
    }
  }
  while ((r = gnutls_bye(session, GNUTLS_SHUT_WR)) < 0 && !gnutls_error_is_fatal(r) && wait_socket(fd, 1))
    ;

out:
  gnutls_deinit(session);
  gnutls_certificate_free_credentials(creds);
  close(fd);
}

/* The ntp-serve command: answer one NTS request */
static void
ntp_serve(char *args)
{
  unsigned char req[MAX_PACKET], res[MAX_PACKET], plain[MAX_PACKET], nonce[16], uid[MAX_PACKET];
  char *w, *save, eef_hex[2 * MAX_PACKET + 1] = "";
  struct sockaddr_in from;
  socklen_t from_len;
  struct timespec now;
  int i, r, off, uid_len = -1, cookies = 1, cookie_len = 100, nonce_len, plain_len = 0;
  int ct_len, body_off, ef_len, eef_len = 0;
  int no_uid = 0, bad_uid = 0, short_uid = 0, no_auth = 0, bad_auth = 0, nak = 0, plain_cookie = 0;
  int after_auth = 0, drop = 0, mode = 4, stratum = 1;
  uint32_t hi, lo;

  for (w = strtok_r(args, " \t", &save); w; w = strtok_r(NULL, " \t", &save)) {
    if (!strncmp(w, "cookies=", 8))
      cookies = atoi(w + 8);
    else if (!strncmp(w, "len=", 4))
      cookie_len = atoi(w + 4);
    else if (!strcmp(w, "uid=none"))
      no_uid = 1;
    else if (!strcmp(w, "uid=bad"))
      bad_uid = 1;
    else if (!strcmp(w, "uid=short"))
      short_uid = 1;
    else if (!strcmp(w, "auth=none"))
      no_auth = 1;
    else if (!strcmp(w, "auth=bad"))
      bad_auth = 1;
    else if (!strcmp(w, "nak"))
      nak = 1;
    else if (!strcmp(w, "plain-cookie"))
      plain_cookie = 1;
    else if (!strcmp(w, "after-auth"))
      after_auth = 1;
    else if (!strncmp(w, "eef=", 4))
      snprintf(eef_hex, sizeof (eef_hex), "%s", w + 4);
    else if (!strncmp(w, "mode=", 5))
      mode = atoi(w + 5);
    else if (!strncmp(w, "stratum=", 8))
      stratum = atoi(w + 8);
    else if (!strcmp(w, "drop"))
      drop = 1;
    else
      die("bad ntp-serve option", w);
  }
  if (cookies < 0 || cookie_len < 0 || cookie_len > 2 * MAX_COOKIE)
    die("bad ntp-serve", args);

  if (ntp_server_fd < 0)
    ntp_server_fd = bound_socket(123);

  if (!wait_for(timeout, ntp_server_fd)) {
    printf("ntps-none\n");
    fflush(stdout);
    return;
  }
  from_len = sizeof (from);
  r = recvfrom(ntp_server_fd, req, sizeof (req), 0, (struct sockaddr *)&from, &from_len);
  if (r < 48)
    die("recvfrom() failed", strerror(errno));
  print_hex("ntps-recv", req, r);

  /* The request's unique identifier */
  for (off = 48; off + 4 <= r; off += ef_len) {
    ef_len = req[off + 2] << 8 | req[off + 3];
    if (ef_len < 4 || off + ef_len > r)
      break;
    if ((req[off] << 8 | req[off + 1]) == 0x0104) {
      uid_len = ef_len - 4;
      memcpy(uid, req + off + 4, uid_len);
    }
  }

  if (drop)
    return;

  /* The header */
  memset(res, 0, sizeof (res));
  clock_gettime(CLOCK_REALTIME, &now);
  hi = htonl((uint32_t)(now.tv_sec + JAN_1970));
  lo = htonl((uint32_t)(now.tv_nsec * 4.294967296));
  res[0] = (req[0] & 0x38) | mode;
  res[1] = nak ? 0 : stratum;
  res[2] = req[2];
  res[3] = 0xe9;
  if (nak)
    memcpy(res + 12, "NTSN", 4);
  else
    memcpy(res + 12, "\x7f\x7f\x01\x01", 4);
  memcpy(res + 16, &hi, 4);
  memcpy(res + 20, &lo, 4);
  memcpy(res + 24, req + 40, 8);
  memcpy(res + 32, &hi, 4);
  memcpy(res + 36, &lo, 4);
  memcpy(res + 40, &hi, 4);
  memcpy(res + 44, &lo, 4);
  memcpy(packet, res, 48);
  packet_len = 48;

  if (!no_uid && uid_len >= 0) {
    if (bad_uid)
      uid[0] ^= 0xff;
    add_ef(0x0104, uid, short_uid && uid_len > 0 ? uid_len - 4 : uid_len);
  }
  if (plain_cookie) {
    memset(plain, 0x55, cookie_len);
    add_ef(0x0204, plain, cookie_len);
  }

  if (!nak && !no_auth) {
    if (!nts_key_len)
      die("no NTS keys", NULL);
    /* The encrypted cookies (and an extra field) */
    for (i = 0; i < cookies; i++) {
      if (plain_len + 4 + cookie_len > (int)sizeof (plain))
        die("too many cookies", NULL);
      plain[plain_len] = 0x02;
      plain[plain_len + 1] = 0x04;
      plain[plain_len + 2] = (4 + cookie_len) >> 8;
      plain[plain_len + 3] = 4 + cookie_len;
      memset(plain + plain_len + 4, 0xc0 + i, cookie_len);
      plain_len += 4 + cookie_len;
    }
    eef_len = hex_to_bytes(eef_hex, plain + plain_len, sizeof (plain) - plain_len);
    plain_len += eef_len;

    nonce_len = aead == 30 ? 12 : 16;
    for (i = 0; i < nonce_len; i++)
      nonce[i] = 0x50 + i;
    ct_len = plain_len + 16;
    memset(req, 0, sizeof (req));
    req[0] = nonce_len >> 8;
    req[1] = nonce_len;
    req[2] = ct_len >> 8;
    req[3] = ct_len;
    memcpy(req + 4, nonce, nonce_len);
    body_off = 4 + (nonce_len + 3) / 4 * 4;
    if (body_off + ct_len + 4 > (int)sizeof (req) || packet_len + 4 + body_off + ct_len + 4 > MAX_PACKET)
      die("response too long", NULL);
    aead_encrypt(s2c_key, nonce, nonce_len, packet, packet_len, plain, plain_len, req + body_off);
    if (bad_auth)
      req[body_off] ^= 0xff;
    add_ef(0x0404, req, body_off + (ct_len + 3) / 4 * 4);
  }
  if (after_auth) {
    memset(plain, 0, 16);
    add_ef(0x7777, plain, 16);
  }

  print_hex("ntps-send", packet, packet_len);
  if (sendto(ntp_server_fd, packet, packet_len, 0, (struct sockaddr *)&from, from_len) < 0)
    die("sendto() failed", strerror(errno));
}

int
main(int argc, char **argv)
{
  static char line[2 * MAX_KE_MESSAGE + 4096];
  char *cmd, *args, *s;
  unsigned char body[MAX_PACKET];
  unsigned int a, b, c, d;
  int type, len, n;
  double interval;
  FILE *f;

  if (argc != 2)
    die("usage: ntp-script SCRIPT", NULL);
  f = fopen(argv[1], "r");
  if (!f)
    die("can't open", argv[1]);

  memset(&dest, 0, sizeof (dest));
  dest.sin_family = AF_INET;
  dest.sin_port = htons(123);
  inet_pton(AF_INET, "192.168.123.1", &dest.sin_addr);

  while (fgets(line, sizeof (line), f)) {
    if ((s = strchr(line, '#')))
      *s = '\0';
    line[strcspn(line, "\r\n")] = '\0';
    cmd = strtok(line, " \t");
    if (!cmd)
      continue;
    args = strtok(NULL, "");
    if (!args)
      args = "";
    while (*args == ' ' || *args == '\t')
      args++;

    if (!strcmp(cmd, "to")) {
      char addr[64];
      if (sscanf(args, "%63s %u", addr, &a) != 2 || inet_pton(AF_INET, addr, &dest.sin_addr) != 1)
        die("bad to", args);
      dest.sin_port = htons(a);
    } else if (!strcmp(cmd, "bind")) {
      open_socket(atoi(args));
    } else if (!strcmp(cmd, "timeout")) {
      timeout = atof(args);
    } else if (!strcmp(cmd, "wait")) {
      wait_for(atof(args), -1);
    } else if (!strcmp(cmd, "echo")) {
      printf("%s\n", args);
      fflush(stdout);
    } else if (!strcmp(cmd, "new")) {
      int prec = -20;
      b = 0, c = 6;
      n = sscanf(args, "%x %u %u %d", &a, &b, &c, &prec);
      if (n < 1)
        die("bad new", args);
      memset(packet, 0, sizeof (packet));
      packet[0] = a;
      packet[1] = b;
      packet[2] = c;
      packet[3] = (signed char)prec;
      packet_len = 48;
    } else if (!strcmp(cmd, "org")) {
      set_ts(24, args);
    } else if (!strcmp(cmd, "rx")) {
      set_ts(32, args);
    } else if (!strcmp(cmd, "tx")) {
      set_ts(40, args);
    } else if (!strcmp(cmd, "ef")) {
      char hex[2 * MAX_PACKET + 1] = "";
      if (sscanf(args, "%x %2200s", &d, hex) < 1)
        die("bad ef", args);
      type = d;
      len = hex_to_bytes(hex, body, sizeof (body));
      add_ef(type, body, len);
    } else if (!strcmp(cmd, "raw")) {
      packet_len += hex_to_bytes(args, packet + packet_len, MAX_PACKET - packet_len);
    } else if (!strcmp(cmd, "trunc")) {
      packet_len = atoi(args);
      if (packet_len < 0 || packet_len > MAX_PACKET)
        die("bad trunc", args);
    } else if (!strcmp(cmd, "mac")) {
      add_mac(args);
    } else if (!strcmp(cmd, "unix")) {
      if (sscanf(args, "%u %u", &a, &b) != 2)
        die("bad unix", args);
      memset(&unix_dest, 0, sizeof (unix_dest));
      unix_dest.sun_family = AF_UNIX;
      snprintf(unix_dest.sun_path, sizeof (unix_dest.sun_path), "/clknetsim/unix/%u:%u", a, b);
    } else if (!strcmp(cmd, "sock")) {
      send_sock_sample(args);
    } else if (!strcmp(cmd, "ke")) {
      nts_ke(args);
    } else if (!strcmp(cmd, "ke-serve")) {
      nts_ke_serve(args);
    } else if (!strcmp(cmd, "ntp-serve")) {
      ntp_serve(args);
    } else if (!strcmp(cmd, "uid")) {
      len = atoi(args);
      if (len < 0 || len > MAX_PACKET)
        die("bad uid", args);
      for (n = 0; n < len; n++)
        body[n] = uid_counter * 7 + n;
      uid_counter++;
      add_ef(0x0104, body, len);
    } else if (!strcmp(cmd, "cookie")) {
      int flip = -1;
      if (sscanf(args, "%d %d", &n, &flip) < 1 || n < 0 || n >= n_cookies)
        die("bad cookie", args);
      memcpy(body, cookies[n], cookie_lens[n]);
      if (flip >= 0 && flip < cookie_lens[n])
        body[flip] ^= 0xff;
      add_ef(0x0204, body, cookie_lens[n]);
    } else if (!strcmp(cmd, "placeholder")) {
      len = n_cookies > 0 ? cookie_lens[0] : 0;
      if (sscanf(args, "%d %d", &n, &len) < 1 || len < 0 || len > MAX_COOKIE)
        die("bad placeholder", args);
      memset(body, 0, sizeof (body));
      while (n-- > 0)
        add_ef(0x0304, body, len);
    } else if (!strcmp(cmd, "auth")) {
      add_nts_auth(args);
    } else if (!strcmp(cmd, "send")) {
      n = 1;
      interval = 0.0;
      sscanf(args, "%d %lf", &n, &interval);
      send_packet(n, interval);
    } else {
      die("unknown command", cmd);
    }
  }

  fclose(f);
  printf("done\n");
  fflush(stdout);

  /* Wait for the end of the simulation */
  while (1)
    wait_for(1000.0, -1);
}
