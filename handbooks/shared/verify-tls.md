Test from where your clients connect, with OpenSSL 3.5 or newer, which can offer the hybrid group:

```sh
openssl s_client -connect app.example.com:443 -servername app.example.com \
  -groups X25519MLKEM768 </dev/null 2>&1 \
  | grep -E "Negotiated TLS1.3 group|Peer Temp Key|alert"
```

`Negotiated TLS1.3 group: X25519MLKEM768` means the server supports it. Repeat with
`-groups X25519` to see what a client without post-quantum support gets: a `Peer Temp Key: X25519`
line, or a handshake failure alert if the server requires a post-quantum group. A cloud load
balancer or CDN in front of the cluster terminates TLS itself, so test through the same path your
clients use.
