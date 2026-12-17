# PoPP

## Summary

`require_popp` is configured or the request carries a `popp` header, but the PoPP token
could not be validated. The error detail lists the failing validation steps.

## Examples

- request is missing `popp` header or the token could not be parsed
- `typ != "vnd.telematik.popp+jwt"`
- token JWK not found in the signed key set of the PoPP issuer. The PEP fetches the entity
  statement from `$pep_popp_issuer/.well-known/openid-federation` and the key set from the
  `signed_jwks_uri` it names
- the key set cannot be fetched or is not accepted:
  - `signed_jwks_uri` is not on the origin (scheme, host, port) of `pep_popp_issuer`, is
    empty, or carries credentials; a relative URI is resolved against the issuer, plain
    `http` is only accepted if the issuer itself uses `http`
  - the issuer answers with a redirect; redirects are not followed, so `pep_popp_issuer`
    has to be the final address
  - the response is empty or is not a signed document, or a key has no `kid`; the error
    names the size of the response, never its content
- token issued in the future (after considering `pep_leeway`, i.e. `(iat - pep_leeway) > now)`
- token expired (`iat + $pep_dpop_validity + $pep_leeway > now`)
