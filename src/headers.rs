use crate::error::{Error, ErrorType, Result};
pub(crate) type RequestHeader = http::request::Parts;
pub(crate) type ResponseHeader = http::response::Parts;

// Proxy streaming and mirroring also cover gRPC variants such as grpc-web.
// GRPCRoute matches the narrower native media type in gateway::routes.
pub(crate) fn has_grpc_prefix(value: &[u8]) -> bool {
    const PREFIX: &[u8] = b"application/grpc";
    value
        .trim_ascii_start()
        .get(..PREFIX.len())
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(PREFIX))
}

pub(crate) fn response(status: u16) -> Result<ResponseHeader> {
    http::Response::builder()
        .status(status)
        .body(())
        .map(|r| r.into_parts().0)
        .map_err(|e| Error::explain(ErrorType::HTTPStatus(500), e.to_string()))
}

pub(crate) trait HeaderExt {
    fn headers_mut(&mut self) -> &mut http::HeaderMap;
    fn insert_header(&mut self, name: impl AsRef<str>, value: impl AsRef<[u8]>) -> Result<()> {
        let name = http::HeaderName::try_from(name.as_ref())
            .map_err(|e| Error::explain(ErrorType::HTTPStatus(500), e.to_string()))?;
        let value = http::HeaderValue::from_bytes(value.as_ref())
            .map_err(|e| Error::explain(ErrorType::HTTPStatus(500), e.to_string()))?;
        self.headers_mut().insert(name, value);
        Ok(())
    }
    fn append_header(&mut self, name: impl AsRef<str>, value: impl AsRef<[u8]>) -> Result<()> {
        let name = http::HeaderName::try_from(name.as_ref())
            .map_err(|e| Error::explain(ErrorType::HTTPStatus(500), e.to_string()))?;
        let value = http::HeaderValue::from_bytes(value.as_ref())
            .map_err(|e| Error::explain(ErrorType::HTTPStatus(500), e.to_string()))?;
        self.headers_mut().append(name, value);
        Ok(())
    }
    fn remove_header(&mut self, name: impl AsRef<str>) {
        self.headers_mut().remove(name.as_ref());
    }
}
impl HeaderExt for RequestHeader {
    fn headers_mut(&mut self) -> &mut http::HeaderMap {
        &mut self.headers
    }
}
impl HeaderExt for ResponseHeader {
    fn headers_mut(&mut self) -> &mut http::HeaderMap {
        &mut self.headers
    }
}
