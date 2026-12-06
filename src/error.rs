use std::fmt;

pub type Result<T> = std::result::Result<T, Box<Error>>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErrorSource {
    Internal,
    Upstream,
    Downstream,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErrorType {
    HTTPStatus(u16),
    ConnectError,
    ConnectTimedout,
    TLSHandshakeTimedout,
    ReadTimedout,
    WriteTimedout,
    ReadError,
    WriteError,
    ConnectionClosed,
    Custom(&'static str),
}

#[derive(Debug)]
pub struct Error {
    kind: ErrorType,
    source: ErrorSource,
    message: String,
    headers: Vec<(String, String)>,
}
impl Error {
    pub fn explain(kind: ErrorType, message: impl Into<String>) -> Box<Self> {
        Box::new(Self {
            kind,
            source: ErrorSource::Internal,
            message: message.into(),
            headers: Vec::new(),
        })
    }
    pub fn with_headers(mut self: Box<Self>, headers: Vec<(String, String)>) -> Box<Self> {
        self.headers = headers;
        self
    }
    pub fn headers(&self) -> &[(String, String)] {
        &self.headers
    }
    pub fn etype(&self) -> &ErrorType {
        &self.kind
    }
    pub fn esource(&self) -> &ErrorSource {
        &self.source
    }
    pub fn into_up(mut self: Box<Self>) -> Box<Self> {
        self.source = ErrorSource::Upstream;
        self
    }
    pub fn into_down(mut self: Box<Self>) -> Box<Self> {
        self.source = ErrorSource::Downstream;
        self
    }
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?} {:?}: {}", self.source, self.kind, self.message)
    }
}
impl std::error::Error for Error {}
