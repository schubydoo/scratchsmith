//! The limit on an answer that oci-client reads whole into memory, whatever its `Content-Length` says.

use http_body::{Body, Frame};
use oci_client::transport::{self, BoxError};
use std::pin::Pin;
use std::task::{ready, Context, Poll};

/// The most of one answer that is held in memory. `unpack` and the pull of an image have a lower one,
/// `unpack::MAX_JSON_BYTES`.
pub(super) const LIMIT: usize = 16 * 1024 * 1024;

/// How the error for more starts. The rest is fixed text too, so it can be shown.
pub(in crate::registry) const OVER_LIMIT: &str = "refusing to read more than ";

/// A body that reads nothing until it is asked, so an answer that oci-client does not read, such as the
/// one to an upload, can have any size. It then gives all of `inner` as one frame: a list of the frames
/// of a server that sends single bytes would take many times their size.
pub(super) struct Capped {
    // None at the end of it, or past the limit.
    inner: Option<transport::Body>,
    read: Vec<u8>,
    // What to name in the error for more than `LIMIT`. None cuts the body there.
    refuse: Option<&'static str>,
}

impl Capped {
    pub(super) fn new(inner: transport::Body, refuse: Option<&'static str>) -> Self {
        Self {
            inner: Some(inner),
            read: Vec::new(),
            refuse,
        }
    }
}

impl Body for Capped {
    type Data = <transport::Body as Body>::Data;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context,
    ) -> Poll<Option<Result<Frame<Self::Data>, BoxError>>> {
        while let Some(inner) = &mut self.inner {
            let Some(frame) = ready!(Pin::new(inner).poll_frame(cx)?) else {
                self.inner = None;
                break;
            };
            // Trailers say nothing that oci-client reads.
            let Ok(data) = frame.into_data() else {
                continue;
            };
            let room = LIMIT - self.read.len();
            self.read.extend_from_slice(&data[..data.len().min(room)]);
            if data.len() > room {
                self.inner = None;
                if let Some(what) = self.refuse {
                    self.read = Vec::new();
                    let text = format!("{OVER_LIMIT}{LIMIT} bytes ({} MiB) of {what}", LIMIT >> 20);
                    return Poll::Ready(Some(Err(text.into())));
                }
            }
        }
        let read = std::mem::take(&mut self.read);
        Poll::Ready((!read.is_empty()).then(|| Ok(Frame::data(read.into()))))
    }
}
