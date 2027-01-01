//! The warning about a registry that goes quiet while a command waits for it. Nothing here ends the
//! wait: 3.0 will, at `END`. Until then only the end of the connection does: the other side closes it,
//! or it is lost and the limits of TCP end it (`registry_client`). A read timeout cannot tell a slow
//! upload from a silent registry, because reqwest counts the time of the whole upload. So the upload
//! is handed over in small steps, and each step counts as progress.

use http_body::{Body, Frame, SizeHint};
use oci_client::transport;
use std::future::Future;
use std::pin::{pin, Pin};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{ready, Context, Poll};
use std::time::Duration;
use tokio::time::{Instant, Sleep};

/// How long nothing may move before the first warning. As long as the other waits for an answer
/// (`TOKEN_READ_TIMEOUT`). A shorter time would warn about a registry that is only busy with a large
/// layer, and about the end of a slow upload: the last step is on its way when the kernel has it,
/// so what is still in the socket buffer moves unseen. Shorter in the tests, which wait for it.
pub(super) const LIMIT: Duration = Duration::from_secs(if cfg!(test) { 2 } else { 60 });

/// How long nothing may move before 3.0 ends the request (decision-292). 2.x only announces it. What
/// is still in the send buffer of the system moves unseen here too (TASK-1127).
pub(super) const END: Duration = Duration::from_mins(30);

// The most of an upload that is handed over at once.
const STEP: usize = 64 * 1024;

type Bytes = <reqwest::Body as Body>::Data;

/// Warns about the requests of one session.
pub(super) struct Silence {
    limit: Duration,
    end: Duration,
    // The last warning. Several requests can wait for one registry, as in `index`.
    pub(super) said: Mutex<Option<(String, Instant)>>,
}

impl Silence {
    pub(super) fn new(limit: Duration, end: Duration) -> Arc<Self> {
        Arc::new(Self {
            limit,
            end,
            said: Mutex::default(),
        })
    }

    fn say(&self, host: &str, quiet: Duration, ends: bool) {
        let quiet = quiet.as_secs();
        let text = if ends {
            format!(
                "warning: scratchsmith has seen no data move to or from {host} for {quiet} seconds, \
                 and goes on waiting. Waiting longer than this for a request is deprecated, and 3.0 \
                 will end such a request with exit code 1. Check the registry and the network"
            )
        } else {
            format!(
                "warning: {host} has sent and taken no data for {quiet} seconds; scratchsmith goes on \
                 waiting"
            )
        };
        let mut said = self.said.lock().unwrap_or_else(PoisonError::into_inner);
        let again = |(last, at): &(String, Instant)| *last == text && at.elapsed() < self.limit;
        if !said.as_ref().is_some_and(again) {
            crate::stderr::line(format_args!("{text}"));
            *said = Some((text, Instant::now()));
        }
    }
}

// One wait. It warns after `limit`, then each time that the silence is twice as long as at the last
// warning, so a job that hangs for hours gets a few lines and not hundreds. Once in each silence, at
// `end`, it names 3.0.
struct Wait {
    silence: Arc<Silence>,
    host: String,
    since: Instant,
    next: Duration,
    // None once it is said.
    end: Option<Duration>,
    sleep: Pin<Box<Sleep>>,
}

impl Wait {
    fn new(silence: &Arc<Silence>, host: String) -> Self {
        let since = Instant::now();
        Self {
            silence: silence.clone(),
            host,
            since,
            next: silence.limit,
            end: Some(silence.end),
            sleep: Box::pin(tokio::time::sleep_until(since + silence.limit)),
        }
    }

    // Call this when the wait goes on. `moved` is when data moved last. Nothing wakes the wait then, so
    // it looks at least once per limit, or a new silence would get its first warning late.
    fn poll(&mut self, cx: &mut Context, moved: Instant) {
        let limit = self.silence.limit;
        if moved > self.since {
            (self.since, self.next) = (moved, limit);
            self.end = Some(self.silence.end);
            self.sleep.as_mut().reset(moved + limit);
        }
        while self.sleep.as_mut().poll(cx).is_ready() {
            let now = Instant::now();
            if self.since + self.next <= now {
                self.silence.say(&self.host, self.next, false);
                self.next *= 2;
            }
            if let Some(end) = self.end.take_if(|end| self.since + *end <= now) {
                self.silence.say(&self.host, end, true);
            }
            let next = self.end.map_or(self.next, |end| end.min(self.next));
            let look = (self.since + next).min(now + limit);
            self.sleep.as_mut().reset(look);
        }
    }
}

fn host(url: &reqwest::Url) -> String {
    super::shown(&url.origin().ascii_serialization())
}

/// `client.execute`, with the warning until the head of the answer is there.
pub(super) async fn execute(
    client: &reqwest::Client,
    request: reqwest::Request,
    silence: Option<&Arc<Silence>>,
) -> reqwest::Result<reqwest::Response> {
    match silence {
        None => client.execute(request).await,
        Some(silence) => watch(request, silence, |request| client.execute(request)).await,
    }
}

/// `send`, with the warning until it is done. The tests give a `send` with no socket.
pub(super) async fn watch<F: Future<Output = reqwest::Result<reqwest::Response>>>(
    mut request: reqwest::Request,
    silence: &Arc<Silence>,
    send: impl FnOnce(reqwest::Request) -> F,
) -> reqwest::Result<reqwest::Response> {
    let mut wait = Wait::new(silence, host(request.url()));
    let moved = Arc::new(Mutex::new(wait.since));
    if let Some(inner) = request.body_mut().take() {
        *request.body_mut() = Some(reqwest::Body::wrap(Upload {
            inner,
            rest: Bytes::new(),
            moved: moved.clone(),
        }));
    }
    let mut answer = pin!(send(request));
    std::future::poll_fn(|cx| {
        let polled = answer.as_mut().poll(cx);
        if polled.is_pending() {
            let moved = *moved.lock().unwrap_or_else(PoisonError::into_inner);
            wait.poll(cx, moved);
        }
        polled
    })
    .await
}

/// The body of `answer` for oci-client, with the warning while its reader waits for more of it.
pub(super) fn body(
    answer: reqwest::Response,
    silence: Option<&Arc<Silence>>,
) -> http::Response<transport::Body> {
    let host = host(answer.url());
    let answer = http::Response::from(answer);
    match silence {
        None => answer.map(transport::Body::wrap),
        Some(silence) => answer.map(|inner| {
            transport::Body::wrap(Download {
                inner,
                silence: silence.clone(),
                host,
                wait: None,
            })
        }),
    }
}

// A request body in steps. hyper takes the next one when it has room, so when the last ones moved. It
// cannot be sent twice, so `follow` and the token renewal copy the request before.
struct Upload {
    inner: reqwest::Body,
    rest: Bytes,
    moved: Arc<Mutex<Instant>>,
}

impl Body for Upload {
    type Data = Bytes;
    type Error = reqwest::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context,
    ) -> Poll<Option<reqwest::Result<Frame<Bytes>>>> {
        if self.rest.is_empty() {
            match ready!(Pin::new(&mut self.inner).poll_frame(cx)) {
                Some(Ok(frame)) => match frame.into_data() {
                    Ok(data) => self.rest = data,
                    Err(trailers) => return Poll::Ready(Some(Ok(trailers))),
                },
                end => return Poll::Ready(end),
            }
        }
        *self.moved.lock().unwrap_or_else(PoisonError::into_inner) = Instant::now();
        let step = self.rest.len().min(STEP);
        Poll::Ready(Some(Ok(Frame::data(self.rest.split_to(step)))))
    }

    fn is_end_stream(&self) -> bool {
        self.rest.is_empty() && self.inner.is_end_stream()
    }

    // Exact, or hyper would send the body in chunks and with no length.
    fn size_hint(&self) -> SizeHint {
        let rest = self.rest.len() as u64;
        let inner = self.inner.size_hint();
        inner
            .exact()
            .map_or_else(SizeHint::default, |n| SizeHint::with_exact(n + rest))
    }
}

struct Download {
    inner: reqwest::Body,
    silence: Arc<Silence>,
    host: String,
    // Only while the reader waits: the time that it takes itself is no silence.
    wait: Option<Wait>,
}

impl Body for Download {
    type Data = Bytes;
    type Error = reqwest::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context,
    ) -> Poll<Option<reqwest::Result<Frame<Bytes>>>> {
        let this = self.get_mut();
        let polled = Pin::new(&mut this.inner).poll_frame(cx);
        if polled.is_ready() {
            this.wait = None;
        } else {
            let wait = this
                .wait
                .get_or_insert_with(|| Wait::new(&this.silence, this.host.clone()));
            wait.poll(cx, wait.since);
        }
        polled
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}
