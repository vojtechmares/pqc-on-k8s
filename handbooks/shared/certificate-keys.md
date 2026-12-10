A cert-manager `Certificate` without `spec.privateKey` gets an RSA 2048 key, and so does an
`Ingress` or `Gateway` whose cert-manager annotations do not name an algorithm. Nothing in the
cluster tells you. Set the key in the Certificate, or in the annotations where cert-manager reads
them:

```yaml
# a Certificate
spec:
  privateKey:
    algorithm: ECDSA
    size: 384               # P-384
    rotationPolicy: Always  # the default since cert-manager 1.18
---
# an Ingress or Gateway that cert-manager acts on
metadata:
  annotations:
    cert-manager.io/private-key-algorithm: ECDSA
    cert-manager.io/private-key-size: "384"
```

The baseline profile flags RSA keys of 2048 bits or less, so RSA 4096 also passes it. The strict
profile accepts only ECDSA P-384: check that your issuer and every client accept it before you
enforce it. A new key arrives with the next issuance, and `cmctl renew <name> -n <namespace>`
forces one. Tested with cert-manager 1.21.3: ECDSA P-384 with the annotations, RSA 2048 without.
