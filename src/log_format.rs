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

//! Text form of the PEP's log output: the stdout format (one line per event) and the escaping of
//! values that come from a request. The OTLP export is set up in `otel`; it takes the console
//! layer from here.

use std::borrow::Cow;

use tracing_subscriber::Layer;
use tracing_subscriber::filter::filter_fn;
use tracing_subscriber::fmt::FmtContext;
use tracing_subscriber::fmt::FormatEvent;
use tracing_subscriber::fmt::FormatFields;
use tracing_subscriber::fmt::format::Writer;
use tracing_subscriber::fmt::time::{FormatTime, SystemTime};
use tracing_subscriber::registry::LookupSpan;

use crate::security_event::is_security_event;

/// Escapes the characters that can end a log record or change how a log viewer shows it: control
/// characters (C0, DEL, C1) and the Unicode line and paragraph separators. Error texts carry
/// values of the request, such as the unsigned `kid` of an access token; unescaped, a line break
/// in such a value would end the record and start one of the client's wording.
pub(crate) fn escape_control(text: &str) -> Cow<'_, str> {
    fn needs_escape(c: char) -> bool {
        c.is_control() || matches!(c, '\u{2028}' | '\u{2029}')
    }
    if !text.chars().any(needs_escape) {
        return Cow::Borrowed(text);
    }
    // `map` would need one type for both arms (`EscapeDefault` vs. `char`), i.e. a `String`
    // per character; `fold` appends to one buffer instead.
    let escaped = text
        .chars()
        .fold(String::with_capacity(text.len() + 8), |mut out, c| {
            if needs_escape(c) {
                out.extend(c.escape_default());
            } else {
                out.push(c);
            }
            out
        });
    Cow::Owned(escaped)
}

/// `<time> <LEVEL> <span:name:path:> <event fields> <message>`, one line per event.
struct PepStdoutFormat;

impl<S, N> FormatEvent<S, N> for PepStdoutFormat
where
    S: tracing::Subscriber + for<'a> LookupSpan<'a>,
    N: for<'a> FormatFields<'a> + 'static,
{
    fn format_event(
        &self,
        ctx: &FmtContext<'_, S, N>,
        mut writer: Writer<'_>,
        event: &tracing::Event<'_>,
    ) -> std::fmt::Result {
        SystemTime.format_time(&mut writer)?;
        write!(writer, " {:>5} ", event.metadata().level())?;

        // full span name path, root → leaf, names only (no span fields)
        if let Some(scope) = ctx.event_scope() {
            for span in scope.from_root() {
                write!(writer, "{}:", span.name())?;
            }
            write!(writer, " ")?;
        }

        let mut visitor = FieldsThenMessage::default();
        event.record(&mut visitor);
        visitor.write(&mut writer)?;

        writeln!(writer)
    }
}

/// Field visitor that buffers the special `message` field and emits it *after*
/// the other fields, yielding `field=value … message`.
#[derive(Default)]
struct FieldsThenMessage {
    fields: String,
    message: Option<String>,
}

impl tracing::field::Visit for FieldsThenMessage {
    // The typed `record_*` methods default to forwarding here, so this catches
    // every field. `message` is recorded as `fmt::Arguments`, whose Debug is the
    // plain rendered text (no quotes); other values keep their Debug form, so
    // string fields stay quoted (e.g. `etag="…"`) exactly as before. The message and
    // `Display` fields such as `error` of `#[instrument(err)]` render unescaped, so every
    // rendered value passes `escape_control`; quoted strings contain no control characters.
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        use std::fmt::Write as _;
        let rendered = format!("{value:?}");
        let rendered = escape_control(&rendered);
        if field.name() == "message" {
            self.message = Some(rendered.into_owned());
        } else {
            let _ = write!(self.fields, "{}={} ", field.name(), rendered);
        }
    }
}

impl FieldsThenMessage {
    fn write(&self, writer: &mut Writer<'_>) -> std::fmt::Result {
        let fields = self.fields.trim_end();
        write!(writer, "{fields}")?;
        if let Some(msg) = &self.message {
            if !fields.is_empty() {
                write!(writer, " ")?;
            }
            write!(writer, "{msg}")?;
        }
        Ok(())
    }
}

/// Console (stdout) log layer in `PepStdoutFormat`. Security events are left out: they are
/// exported to the telemetry gateway only (see `docs/reference/Telemetry.md`).
pub(crate) fn console_layer<S, W>(writer: W) -> impl Layer<S>
where
    S: tracing::Subscriber + for<'a> LookupSpan<'a>,
    W: for<'w> tracing_subscriber::fmt::MakeWriter<'w> + Send + Sync + 'static,
{
    tracing_subscriber::fmt::layer()
        .with_writer(writer)
        .event_format(PepStdoutFormat)
        .with_filter(filter_fn(|meta| !is_security_event(meta)))
}

#[cfg(test)]
mod stdout_fmt_tests {
    use super::PepStdoutFormat;
    use std::sync::{Arc, Mutex};
    use tracing_subscriber::fmt::MakeWriter;

    #[derive(Clone, Default)]
    struct BufWriter(Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for BufWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> MakeWriter<'a> for BufWriter {
        type Writer = BufWriter;
        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }

    // `<time> <LEVEL> <span:path:> <fields> <message>`: full span-name path,
    // no per-span field dumps, event fields kept, message last.
    #[test]
    fn formats_path_fields_then_message() {
        let buf = BufWriter::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(buf.clone())
            .event_format(PepStdoutFormat)
            .finish();

        tracing::subscriber::with_default(subscriber, || {
            let outer = tracing::info_span!("pep_handler", http.method = "GET");
            let _o = outer.enter();
            let inner = tracing::info_span!("refresh_popp", force = true);
            let _i = inner.enter();
            tracing::info!(meta = "@x", etag = "abc", "JWKS refreshed");
        });

        let out = String::from_utf8(buf.0.lock().unwrap().clone()).unwrap();
        let line = out.trim_end();

        // span name path present, root → leaf
        assert!(
            line.contains("pep_handler:refresh_popp:"),
            "path missing: {line}"
        );
        // span FIELDS must not leak onto stdout
        assert!(!line.contains("force="), "span field leaked: {line}");
        assert!(!line.contains("http.method"), "span field leaked: {line}");
        // event fields kept, strings stay quoted
        assert!(line.contains(r#"meta="@x""#), "event field missing: {line}");
        assert!(
            line.contains(r#"etag="abc""#),
            "event field missing: {line}"
        );
        // message rendered last, unquoted
        assert!(
            line.ends_with("JWKS refreshed"),
            "message not last/clean: {line}"
        );
    }

    fn render(emit: impl FnOnce()) -> String {
        let buf = BufWriter::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(buf.clone())
            .event_format(PepStdoutFormat)
            .finish();
        tracing::subscriber::with_default(subscriber, emit);
        String::from_utf8(buf.0.lock().unwrap().clone()).unwrap()
    }

    const FORGED: &str =
        "test-kid\n2026-10-17T21:56:04.537791Z  INFO pep::request: forged\r\u{2028}x";

    // A client value with line breaks in the message stays inside one record.
    #[test]
    fn message_with_line_breaks_is_one_line() {
        let out = render(|| tracing::error!("internal error: pdp: {FORGED} not found"));
        assert_eq!(out.lines().count(), 1, "{out}");
        assert!(
            out.contains(r"test-kid\n2026-10-17T21:56:04.537791Z  INFO"),
            "{out}"
        );
        assert!(out.contains(r"forged\r\u{2028}x not found"), "{out}");
    }

    // `#[instrument(err)]` records the error with `Display`, which renders unescaped.
    #[test]
    fn display_field_with_line_breaks_is_one_line() {
        let err = anyhow::anyhow!("pdp: {FORGED} not found");
        let out = render(|| tracing::error!(error = %err));
        assert_eq!(out.lines().count(), 1, "{out}");
        assert!(out.contains(r"error=pdp: test-kid\n2026"), "{out}");
    }

    // Debug-quoted strings were escaped before and stay unchanged.
    #[test]
    fn quoted_field_is_unchanged() {
        let out = render(|| tracing::info!(kid = FORGED, "kid not found"));
        assert_eq!(out.lines().count(), 1, "{out}");
        assert!(
            out.contains(&format!("kid={FORGED:?} kid not found")),
            "{out}"
        );
    }
}

#[cfg(test)]
mod escape_control_tests {
    use std::borrow::Cow;

    use super::escape_control;

    #[test]
    fn plain_text_is_borrowed() {
        assert!(matches!(
            escape_control("pdp: kid-1 not found ä€"),
            Cow::Borrowed(_)
        ));
    }

    #[test]
    fn control_characters_and_separators_are_escaped() {
        assert_eq!(
            escape_control("a\nb\rc\td\u{1b}[31me\u{7f}f\u{85}g\u{2028}h\u{2029}i"),
            r"a\nb\rc\td\u{1b}[31me\u{7f}f\u{85}g\u{2028}h\u{2029}i"
        );
    }

    #[test]
    fn backslashes_are_kept() {
        assert_eq!(escape_control(r"a\nb"), r"a\nb");
    }
}

#[cfg(test)]
mod console_layer_tests {
    use std::io;
    use std::sync::{Arc, Mutex};

    use tracing_subscriber::layer::SubscriberExt;

    use super::console_layer;
    use crate::security_event::ATTACK_DETECTED;

    #[derive(Clone, Default)]
    struct Buffer(Arc<Mutex<Vec<u8>>>);

    impl io::Write for Buffer {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn security_events_are_not_written_to_the_console() {
        let buffer = Buffer::default();
        let writer = buffer.clone();
        let subscriber = tracing_subscriber::registry().with(console_layer(move || writer.clone()));

        tracing::subscriber::with_default(subscriber, || {
            let _span = tracing::info_span!("request").entered();
            tracing::error!(
                name: ATTACK_DETECTED,
                {
                    attackDetection.capecId = 115,
                    attackDetection.clientIP = "198.51.100.9",
                    user.roles = "Unbekannt",
                },
                "possible attack detected: AccessToken"
            );
            tracing::error!(error = "boom", "ordinary error");
        });

        let out = String::from_utf8(buffer.0.lock().unwrap().clone()).unwrap();
        assert!(!out.contains("possible attack detected"), "{out}");
        assert!(!out.contains("198.51.100.9"), "{out}");
        assert!(
            out.contains("request: error=\"boom\" ordinary error"),
            "{out}"
        );
    }
}
