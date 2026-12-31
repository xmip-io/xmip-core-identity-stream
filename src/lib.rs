#![forbid(unsafe_code)]

//! Identify by the Xmip Stream: one context property of the Xmip Stream, read once its
//! connection may send and called the claim.
//!
//! What the incoming stream had is on the Xmip Stream by then — a header, a
//! routing key, a `From`. This identifier is told which key
//! names the sender and reads it. The claim is *detected*: it was read out of
//! what is there, nobody presented it, and nothing proves it. That is what
//! ADR-0019 clause 5 means by identity traveling on the message layer, and
//! why a Party recognized only this way is a question for authorization.
//!
//! The key is configuration, in the promoted property vocabulary the content
//! technology chose — `edi.x12.isa06`, `hl7.msh.3`, `amqp.reply-to`. The
//! evidence names it, so the record says which key the claim came from:
//!
//! ```text
//! stream.property   the key that was read   evidence
//! ```

use identity::identify::{IdentifyError, Presented, XmipStreamIdentifier};
use stream::BaseStream;
use xcore::Mechanism;
use xcore::ScalarValue;

/// The mechanism this module implements, declared here.
///
/// One context property of the Xmip Stream: a header naming the sender, a
/// routing key. **Identifies. Does not authenticate.**
#[must_use]
pub fn mechanism() -> Mechanism {
    Mechanism::declare(
        env!("CARGO_PKG_NAME"),
        "stream",
        xcore::IdentityClass::SharedSecret,
        xcore::Layer::Message,
        xcore::Assurance::Identifies,
    )
}

/// The evidence name carrying the key the claim was read from.
pub const PROPERTY: &str = "stream.property";

/// Reads one context property of the Xmip Stream.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct XmipStreamProperty {
    key: String,
}

impl XmipStreamProperty {
    /// Read the property under `key`.
    #[must_use]
    pub fn new(key: impl Into<String>) -> Self {
        Self { key: key.into() }
    }

    /// The key this identifier reads.
    #[must_use]
    pub fn key(&self) -> &str {
        &self.key
    }
}

impl XmipStreamIdentifier for XmipStreamProperty {
    fn mechanism(&self) -> Mechanism {
        mechanism()
    }

    fn identify(&self, stream: &BaseStream) -> Result<Option<Presented>, IdentifyError> {
        let value = match stream.context().get(&self.key) {
            None | Some(ScalarValue::Null) => return Ok(None),
            Some(ScalarValue::Text(text)) => text.trim().to_string(),
            Some(ScalarValue::Integer(number)) => number.to_string(),
            Some(ScalarValue::Bool(flag)) => flag.to_string(),
            Some(ScalarValue::Decimal(number)) => number.to_string(),
            Some(ScalarValue::Binary(_)) => {
                return Err(IdentifyError::new(format!(
                    "the property `{}` is binary and does not name anyone",
                    self.key
                )));
            }
        };
        if value.is_empty() {
            return Err(IdentifyError::new(format!(
                "the property `{}` is empty and names nobody",
                self.key
            )));
        }

        Ok(Some(
            Presented::detected(self.mechanism(), value).with_evidence(PROPERTY, &self.key),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use context::Context;
    use stream::XmipStream;
    use xcore::{Established, Layer, XmipStreamId};

    fn stream(context: Context) -> XmipStream {
        XmipStream::of(
            XmipStreamId::new(3),
            None,
            BaseStream::new(b"ISA*00*".to_vec(), None).with_context(context),
        )
    }

    #[test]
    fn a_property_is_presented_as_a_detected_claim_naming_its_key() {
        let context =
            Context::new().with_value("edi.x12.isa06", ScalarValue::Text("PARTYX ".into()));

        let claim = XmipStreamProperty::new("edi.x12.isa06")
            .identify(&stream(context))
            .expect("the stream should be read")
            .expect("the stream should carry a claim");

        assert_eq!(claim.value, "PARTYX");
        assert_eq!(claim.established, Established::Detected);
        assert_eq!(claim.layer(), Layer::Message);
        assert_eq!(claim.mechanism.name(), "stream");
        assert_eq!(
            claim.evidence,
            vec![(PROPERTY.to_string(), "edi.x12.isa06".to_string())]
        );
    }

    #[test]
    fn a_stream_without_the_property_presents_nothing() {
        let context =
            Context::new().with_value("source.uri", ScalarValue::Text("file:///in".into()));

        assert!(
            XmipStreamProperty::new("edi.x12.isa06")
                .identify(&stream(context))
                .expect("the stream should be read")
                .is_none()
        );
    }

    #[test]
    fn a_numeric_property_is_presented_as_its_text() {
        let context = Context::new().with_value("party.number", ScalarValue::Integer(42));

        let claim = XmipStreamProperty::new("party.number")
            .identify(&stream(context))
            .expect("the stream should be read")
            .expect("the stream should carry a claim");

        assert_eq!(claim.value, "42");
    }

    #[test]
    fn a_binary_property_is_an_error_naming_the_key() {
        let context = Context::new().with_value("blob", ScalarValue::Binary(vec![0xff, 0x00]));

        let failure = XmipStreamProperty::new("blob")
            .identify(&stream(context))
            .expect_err("a binary property should be refused");

        assert!(failure.message.contains("`blob` is binary"), "{failure}");
    }

    #[test]
    fn an_empty_property_is_an_error_and_not_an_absence() {
        let context = Context::new().with_value("sender", ScalarValue::Text("  ".into()));

        let failure = XmipStreamProperty::new("sender")
            .identify(&stream(context))
            .expect_err("an empty property should be refused");

        assert!(failure.message.contains("names nobody"), "{failure}");
    }
}
