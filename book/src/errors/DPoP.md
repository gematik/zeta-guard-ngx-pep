# DPoP

## Summary
No `dpop` header or the DPoP proof token was invalid.

## Examples
- DPoP `"typ != "dpop+jwt"`, `alg != "ES256"`
- access token binding mismatch — `cnf.jkt` != [thumbprint](https://datatracker.ietf.org/doc/html/rfc7638) of DPoP's `jwk`
- token expired (`iat + pep_dpop_validity + pep_leeway < now`)
- HTTP method of request does not match `htm`
- [normalized](#normalization) HTTP target URI to does not match normalized `htu`
- the host named by the headers below is not a host name or IP address (it carries a path, `?`,
  `#`, `@`, a quote or another character a host cannot have), or the scheme is not valid or unknown
  without a port, so no HTTP target URI can be built from it

The embedded `jwk` is expected to carry only the mandatory public-key members (for EC:
`kty`, `crv`, `x`, `y`). The optional `alg`, `kid` and `use` members are neither required
nor rejected: a missing `jwk` `alg` is accepted (the proof's protected-header `alg` already
pins `ES256`), while an explicit `jwk` `alg` other than `ES256` is rejected.

## normalization scheme {#normalization}
The request determines its “eigen-URL”, i.e. what would have been the original client
request URI. The host and scheme are determined by looking at the following headers, in
order:
1. `forwarded`, first entry; subfields `proto`, `host` (can optionally include port)
2. `x-forwarded-proto`, `x-forwarded-host`, `x-forwarded-port`, first entry each
3. `host` (can optionally include port)

Both the `htu` claim and “eigen-URL” are then normalized as follows:

1. remove query `?` from the URI
2. lowercase scheme and host
3. remove explicit default port (http: 80, https: 443)
4. convert the path to a fixed form, so that different ways of writing the same path compare
   equal. Every character except the unreserved ones (`A-Z a-z 0-9 - . _ ~`) becomes a
   percent-escape with uppercase hex digits, whether it arrives raw or escaped: `|` and `%7c` both
   become `%7C`. Only a raw `/` or `;` stays as it is; an escaped `%2F` or `%3B` is not equal to
   them. The web server hands over the request path already decoded, so `?`, `#` and `%` in it are
   escaped again.

   As a result, a request for `/a%2Fb` and one for `/a/b` look the same to the PEP, and so do
   `%3B` and `;`. A proof must be signed for the raw form (`/a/b`, `;`): it fits a request whichever
   way the request writes it. A proof signed for `/a%2Fb` or `/a%3Bb` never fits.

   Doubled slashes and dot segments (`//`, `/./`, `/../`) are not normalized: the web server has
   already merged them in the request path, so a proof must be signed for the merged form.

The “eigen-URL” is built from its parts. If the host or scheme named by the headers cannot be part
of a URI (see the last example above), the request is rejected with this error. The error response
is built from the same URL, so the client gets the web server's own `500` page instead of a ZETA
error body.

