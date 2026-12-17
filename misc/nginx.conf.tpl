# vim: ft=nginx
# NOTE: generated from misc/nginx.conf.tpl during `cargo build`
# make sure to escape \{'s not meant for template expansion

# cave: don't include main_modules here, we want to load a custom module below, and
# don't need headers-more for dev/test.
# include main_modules.conf;
include main_common.conf;

# N.b.: this is for dev/test only
env HTTP_PROXY;
env HTTPS_PROXY;
env NO_PROXY;
env http_proxy;
env https_proxy;
env no_proxy;
# OTLP export of the test nginx to the in-process receiver, see tests/common/otlp.rs
env OTEL_EXPORTER_OTLP_ENDPOINT;
env OTEL_SERVICE_NAME;
env OTEL_METRIC_EXPORT_INTERVAL;

daemon off;

{{- if multi_process}}
master_process on;
worker_processes 2;
{{- else}}
master_process off;
{{- endif}}

{{- if as_root}}
# CI — to be able to write out coverage data
user root;
{{- endif}}

load_module modules/libngx_pep.{variant}.{target}.{libsuff};

error_log {error_log};
pid {temp_prefix}logs/nginx.pid;

events \{
    worker_connections 1024;
}

http \{
    include http_common.conf;

    client_body_temp_path {temp_prefix}client_body_temp;
    proxy_temp_path {temp_prefix}proxy_temp;
    scgi_temp_path {temp_prefix}scgi_temp;
    uwsgi_temp_path {temp_prefix}uwsgi_temp;

    ## applies to /ASL and to the inner request's location, see asl_large_body
    client_max_body_size 8m;

    access_log {access_log} if=$log_access;

    ### Global Config

    pep_pdp_issuer https://{pdp_host}/auth/realms/zeta-guard;
    ## server hosting PoPP entity statement at /.well-known/openid-federation
    ## optional if no locations use pep_require_popp
    pep_popp_issuer http://localhost:{port};
    # pep_http_client_connect_timeout 2; # s
    # pep_http_client_timeout 10; # s
    pep_http_client_accept_invalid_certs on;
    pep_asl_testing on;
    {{- if tls}}
    pep_asl_signer_cert "asl.p256.pem";
    pep_asl_signer_key "store:hsm:asl.p256";
    {{- else}}
    pep_asl_signer_cert signer_cert.pem;
    pep_asl_signer_key signer_key.pem;
    {{- endif}}
    pep_asl_ca_cert issuer_cert.pem;
    pep_asl_roots_json roots.json;
    pep_asl_root_ca FAKE.RCA1;
    ## cert: use AuthorityInformationAccess (AIA) from cert (default)
    ## off: disable OCSP checks
    ## https://ocsp.example.org: override responder, ignore cert AIA
    pep_asl_ocsp {ocsp_url};
    pep_asl_ocsp_ttl 1m;
    ## enable or disable no-travel enforcement (ip address consistency)
    pep_no_travel {no_travel};

    {{- if revocation_url}}
    pep_revocation_url {revocation_url};
    {{- endif}}

    ### Location Config

    ## These can be set per-location, but it is recommended to set them once globally, and
    ## only override in specific locations as needed.
    ## enable access phase handler to check access tokens, DPoP and, optionally, PoPP
    pep on;
    ## space separated list of required audiences
    pep_require_aud "https://{pdp_host}";

    ## space separated list of required scopes
    # pep_require_scope "openid profile email";
    ## clock leeway when checking exp,nbf,iat claims in s, default: 60
    ## used for access token, DPoP, and PoPP checks
    # pep_leeway 60;
    ## implied dpop validity in s: iat + pep_dpop_validity + pep_leeway
    # pep_dpop_validity 300;
    ## validate PoPP header and pass along decoded claims as ZETA-PoPP-Token-Content
    pep_require_popp {require_popp};
    ## validity period of popp tokens, either quarter (default) or a fixed duration.
    ## quarter: within the current quarter (see gemSpec_ZETA — A_26477), e.g.:
    ##   pep_popp_validity quarter;
    ## number: duration since iat, e.g.:
    ##   pep_popp_validity 1d; # d h m s
    ## or:
    ##   pep_popp_validity 86400; # defaults to s if no unit given
    ## in both cases, pep_leeway is added
    pep_popp_validity 86400;
    ## forward client data to upstream
    # pep_forward_client_data off;
    ## A_25669-01: forward the full access token payload as ZETA-Access-Token-Content
    # pep_forward_access_token_content off;

    server \{
        include server_common.conf; # must be the first directive in each server block

        listen {port};
        {{- if tls}}
        listen 2{port} ssl;
        ## ssl_certificate doesn't support loading from openssl stores, so tls.p256.pem
        ## must be an actual file prefix/conf/tls.p256.pem, which is committed.
        ## See README.md
        ssl_certificate "tls.p256.pem";
        ssl_certificate_key "store:hsm:tls.p256";
        {{- endif}}


        server_name localhost;

        ## These headers are stripped on upstreams by default for security reasons.
        ## If the information in the ZETA- custom headers is not enough, you can set 0
        ## here to retain the full tokens instead.
        ## Can also be set per-location, but *must* be before
        ## `include proxy_headers.conf;`
        # set $zeta_strip_authorization 0;
        # set $zeta_strip_dpop 0;
        # set $zeta_strip_popp 0;

        location /proxy/ \{
            include proxy_headers.conf;
            proxy_http_version 1.1;
            proxy_pass "http://localhost:8001/";
        }

        include asl.conf;

        location = /.well-known/signed-jwks \{
          pep off;
          default_type application/jwt;
          alias html/signed-jwks.txt;
        }
        location = /.well-known/openid-federation \{
          pep off;
          default_type application/jwt;
          alias html/openid-federation.txt;
        }

        ## mock /pep/achelos_testfachdienst/hellozeta, e.g. for local asl testing
        location = /pep/achelos_testfachdienst/hellozeta \{
          default_type application/json;
          alias html/empty.json;
        }

        ## for integration tests
        location = /ready/ \{
          pep off;
          return 200;
        }
        location = /empty.json \{
          default_type application/json;
          alias html/empty.json;
        }
        location = /with_popp.json \{
          default_type application/json;
          alias html/empty.json;
          pep_require_popp on;
        }
        ## see asl_inner_host_pinned: reflects the Host header the loopback hop arrived with
        location = /host \{
          default_type text/plain;
          return 200 "$http_host";
        }

        ## Shows the ASL marker header as nginx received it, see
        ## asl_inner_marker_header_is_pep_controlled. Multiple values are joined with ", ".
        location = /marker \{
          pep off;
          default_type text/plain;
          return 200 "$http_zeta_asl_inner";
        }

        ## see asl_inner_connection_close_keeps_loopback_connection: the Connection header the
        ## request arrived with, and its ordinal on its connection
        location = /connection \{
          pep off;
          default_type text/plain;
          return 200 "$http_connection|$connection_requests";
        }

        ## see tests/common/echo.rs
        location /echo/ \{
          include proxy_headers.conf;
          proxy_http_version 1.1;
          proxy_pass "http://127.0.0.1:{echo_port}/";

          location /echo/ready/ \{
            pep off;
            proxy_pass "http://127.0.0.1:{echo_port}/ready/";
          }

          location /echo/ws/ \{
            # this location declares its own proxy_set_header, which (non-additively) drops the
            # inherited proxy_headers.conf — so re-include it here, or the PEP returns 500.
            include proxy_headers.conf;
            proxy_pass "http://127.0.0.1:{echo_port}/ws/";

            if ($http_upgrade !~* "^(websocket)?$") \{ return 400; }
            proxy_set_header Upgrade $http_upgrade;
            proxy_set_header Connection $connection_upgrade;
          }

          # After the upgrade, the upstream reads one HTTP request from the tunnel and answers
          # with the headers it received.
          location /echo/ws-tunnel/ \{
            include proxy_headers.conf;
            proxy_pass "http://127.0.0.1:{echo_port}/ws/tunnel/";

            if ($http_upgrade !~* "^(websocket)?$") \{ return 400; }
            proxy_set_header Upgrade $http_upgrade;
            proxy_set_header Connection $connection_upgrade;
          }

          # A WebSocket location without the `if`, to the plain echo endpoint: shows what an
          # upstream receives for a non-WebSocket upgrade when the location does not reject it.
          location /echo/ws-headers/ \{
            include proxy_headers.conf;
            proxy_pass "http://127.0.0.1:{echo_port}/";

            proxy_set_header Upgrade $http_upgrade;
            proxy_set_header Connection $connection_upgrade;
          }
        }
        location /echo-with-popp/ \{
          include proxy_headers.conf;
          proxy_pass "http://127.0.0.1:{echo_port}/";
          pep_require_popp on;
          pep_forward_client_data on;
        }
        ## A_25669-01: all optional forwarding switches on, see popp_and_upstream_headers
        location /echo-forward-all/ \{
          set $zeta_strip_authorization 0;
          set $zeta_strip_dpop 0;
          set $zeta_strip_popp 0;
          include proxy_headers.conf;
          proxy_pass "http://127.0.0.1:{echo_port}/";
          pep_forward_access_token_content on;
        }
        ## DELIBERATELY misconfigured: a pep-protected proxy_pass location that forgot to
        ## `include proxy_headers.conf;`. The PEP must reject requests here with 500
        ## (ProxyHeadersMissing) rather than forward credentials unstripped. See the
        ## proxy_headers_enforcement integration test.
        location /echo-no-headers/ \{
          proxy_pass "http://127.0.0.1:{echo_port}/";
        }
    }
}
