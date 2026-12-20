use serde::{Deserialize, Deserializer, Serialize};
use std::io::{self, Write};

pub const LIMIT: usize = 256 * 1024;

#[derive(Deserialize, Serialize, Debug, Clone, Copy, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Version {
    major: u16,
    minor: u16,
}
pub const V1: Version = Version { major: 1, minor: 0 };

#[derive(Deserialize, Debug, PartialEq, Copy, Clone)]
#[serde(rename_all = "lowercase")]
pub enum Scenario {
    Success,
    Failure,
}

// Missing is valid for an unused parameter. An explicit null is never a valid value.
fn supplied<'de, D: Deserializer<'de>, T: Deserialize<'de>>(de: D) -> Result<Option<T>, D::Error> {
    T::deserialize(de).map(Some)
}

#[derive(Deserialize, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Params {
    #[serde(default, deserialize_with = "supplied")]
    pub scenario: Option<Scenario>,
    #[serde(default, deserialize_with = "supplied")]
    pub operation_id: Option<String>,
}

#[derive(Deserialize, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub protocol: Version,
    kind: String,
    pub request_id: String,
    pub method: String,
    pub params: Params,
}
fn uuid(id: &str) -> bool {
    id.len() == 36
        && id.bytes().enumerate().all(|(i, c)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                c == b'-'
            } else {
                c.is_ascii_digit() || (b'a'..=b'f').contains(&c)
            }
        })
}
impl Request {
    pub fn valid(&self) -> bool {
        self.kind == "request"
            && uuid(&self.request_id)
            && match (&self.params.scenario, &self.params.operation_id) {
                (Some(_), None) => self.method == "Tests.Start",
                (None, Some(id)) => self.method == "Operations.Cancel" && uuid(id),
                (None, None) => matches!(
                    self.method.as_str(),
                    "System.Hello" | "System.GetState" | "Core.Shutdown"
                ),
                _ => false,
            }
    }
}

#[derive(Serialize, Clone, Default, Debug)]
pub struct State {
    pub state_revision: u64,
    pub operation_id: Option<String>,
    pub status: Status,
    pub step: u8,
    pub exit_code: Option<i32>,
}
#[derive(Serialize, Clone, Copy, Default, Debug, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    #[default]
    Idle,
    Running,
    Succeeded,
    Failed,
    Cancelled,
    Timeout,
}

#[derive(Serialize)]
pub struct Message<'a> {
    protocol: Version,
    kind: &'static str,
    request_id: Option<&'a str>,
    event: Option<&'static str>,
    sequence: u64,
    reason_id: Option<&'static str>,
    #[serde(flatten)]
    state: &'a State,
}
impl<'a> Message<'a> {
    pub fn new(state: &'a State, id: Option<&'a str>, reason_id: Option<&'static str>) -> Self {
        let event = id.is_none().then_some("State.Changed");
        let kind = if event.is_some() {
            "event"
        } else if reason_id.is_some() {
            "error"
        } else {
            "response"
        };
        Self {
            protocol: V1,
            kind,
            request_id: id,
            event,
            sequence: state.state_revision,
            reason_id,
            state,
        }
    }
    pub fn send(&self, stream: &mut impl Write) -> io::Result<()> {
        let data = serde_json::to_vec(self)?;
        let mut frame = Vec::with_capacity(data.len() + 4);
        frame.extend_from_slice(&(data.len() as u32).to_le_bytes());
        frame.extend(data);
        stream.write_all(&frame)
    }
}

pub fn frame_size(prefix: [u8; 4]) -> io::Result<usize> {
    let size = u32::from_le_bytes(prefix) as usize;
    if !(1..=LIMIT).contains(&size) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(size)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn fixtures() {
        for raw in [
            include_str!("../../../../contracts/v1/fixtures/hello.json"),
            include_str!("../../../../contracts/v1/fixtures/start.json"),
        ] {
            let r: Request = serde_json::from_str(raw).unwrap();
            assert!(r.valid());
            assert_eq!(r.protocol, V1);
        }
        assert!(
            serde_json::from_str::<Request>(include_str!(
                "../../../../contracts/v1/fixtures/unknown.json"
            ))
            .is_err()
        );
    }
    #[test]
    fn explicit_null_and_duplicate_params() {
        for input in [
            r#"{"scenario":null}"#,
            r#"{"operation_id":null}"#,
            r#"{"scenario":"success","scenario":"failure"}"#,
        ] {
            assert!(serde_json::from_str::<Params>(input).is_err());
        }
    }
    #[test]
    fn sizes() {
        for n in [0, 262145, u32::MAX] {
            assert!(frame_size(n.to_le_bytes()).is_err());
        }
        assert_eq!(frame_size((LIMIT as u32).to_le_bytes()).unwrap(), LIMIT);
    }
    #[test]
    fn event_revision() {
        let state = State {
            state_revision: 8,
            ..State::default()
        };
        let mut bytes = vec![];
        Message::new(&state, None, None).send(&mut bytes).unwrap();
        assert_eq!(
            frame_size(bytes[..4].try_into().unwrap()).unwrap(),
            bytes.len() - 4
        );
        let event: serde_json::Value = serde_json::from_slice(&bytes[4..]).unwrap();
        assert_eq!(event["sequence"], event["state_revision"]);
        assert_eq!(event["event"], "State.Changed");
    }
}
