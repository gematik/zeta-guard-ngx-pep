/*-
 * #%L
 * ngx_pep
 * %%
 * (C) tech@Spree GmbH, 2026, licensed for gematik GmbH
 * %%
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 *
 * *******
 *
 * For additional notes and disclaimer from gematik and in case of changes by gematik find details in the "Readme" file.
 * #L%
 */

//! Security events: OpenTelemetry log records identified by their event name. They are exported
//! to the telemetry gateway only and never written to the console, see
//! `docs/reference/Telemetry.md`.

use std::fmt::Display;

use ngx::http::Request;
use tracing::error;

use crate::ModuleCtx;
use crate::capec::Capec;
use crate::log_format::escape_control;
use crate::request_ops::RequestOps;

/// Event name of the attack-detection log record (A_25404, A_25484-03).
pub const ATTACK_DETECTED: &str = "zeta.attack_detected";

/// Target of all security events. The OTLP exporter uses it as the instrumentation scope name.
const TARGET: &str = "ngx_pep::security_event";

/// Event names of all security events.
const SECURITY_EVENTS: &[&str] = &[ATTACK_DETECTED];

/// Whether `meta` belongs to a security event. Spans never are.
pub fn is_security_event(meta: &tracing::Metadata<'_>) -> bool {
    meta.is_event() && SECURITY_EVENTS.contains(&meta.name())
}

/// Emits a [`ATTACK_DETECTED`] event for `err`, a request rejected with an error that maps to
/// `capec`. `attack_type` narrows the event down for KPIs that do not count by CAPEC ID (only
/// `impossible_travel` so far); `None` omits the attribute.
pub fn attack_detected(
    request: &Request,
    capec: Capec,
    err: &dyn Display,
    attack_type: Option<&'static str>,
) {
    // Set by the access phase when `pep on` validated a token for this request.
    let user_roles = ModuleCtx::user_role(request).as_str();
    let capec_id = capec.id();
    let capec_name = capec.name();
    let client_ip = request.get_client_ip();
    // The error text can carry client values such as the `typ` of a DPoP proof; the OTLP export
    // has no formatter of its own, so escape it here.
    let err = err.to_string();
    let err = escape_control(&err);
    error!(
        name: ATTACK_DETECTED,
        target: TARGET,
        {
            attackDetection.capecId = %capec_id,
            attackDetection.capecName = %capec_name,
            attackDetection.detail = %err,
            attackDetection.origin = "pep",
            attackDetection.clientIP = client_ip,
            attackDetection.type = attack_type,
            user.roles = user_roles,
        },
        "possible attack detected: {err}"
    );
}
