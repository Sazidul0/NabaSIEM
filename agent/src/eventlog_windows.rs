//! The calls to Windows behind eventlog.rs.
use crate::eventlog::{Fail, Log, Place, Raw};
use crate::sys::{text, wide};
use std::ptr::null;
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_ACCESS_DENIED, ERROR_EVT_CHANNEL_NOT_FOUND, ERROR_EVT_QUERY_RESULT_STALE, ERROR_FILE_NOT_FOUND, ERROR_INSUFFICIENT_BUFFER, ERROR_INVALID_OPERATION, ERROR_NOT_FOUND, ERROR_NO_MORE_ITEMS,
    ERROR_TIMEOUT, HANDLE,
};
use windows_sys::Win32::System::EventLog::*;
use windows_sys::Win32::System::Threading::{CreateEventW, ResetEvent, WaitForSingleObject};

struct Evt(EVT_HANDLE);
impl Drop for Evt {
    fn drop(&mut self) {
        if self.0 != 0 {
            // SAFETY: closed once, by its only owner.
            unsafe { EvtClose(self.0) };
        }
    }
}

fn fail(code: u32) -> Fail {
    match code {
        ERROR_EVT_CHANNEL_NOT_FOUND | ERROR_FILE_NOT_FOUND => Fail::Missing,
        ERROR_ACCESS_DENIED => Fail::Denied,
        ERROR_NOT_FOUND | ERROR_EVT_QUERY_RESULT_STALE => Fail::Lost,
        0 => Fail::Other("Windows gives no reason".into()),
        c => Fail::Other(std::io::Error::from_raw_os_error(c as i32).to_string()),
    }
}
fn last() -> u32 {
    // SAFETY: has no conditions.
    unsafe { GetLastError() }
}

fn render(h: EVT_HANDLE, how: u32) -> Result<String, Fail> {
    let mut b = vec![0u16; 4096];
    loop {
        let (mut used, mut n) = (0u32, 0u32);
        // SAFETY: the buffer is as long as we say, in bytes.
        if unsafe { EvtRender(0, h, how, (b.len() * 2) as u32, b.as_mut_ptr().cast(), &mut used, &mut n) } != 0 {
            return Ok(text(&b));
        }
        match last() {
            ERROR_INSUFFICIENT_BUFFER if used as usize > b.len() * 2 && used < 64 << 20 => b.resize(used as usize / 2 + 1, 0),
            c => return Err(fail(c)),
        }
    }
}

pub struct Windows {
    signal: HANDLE,
    results: Option<Evt>,
    bookmark: Option<Evt>,
}

impl Windows {
    pub fn new() -> Self {
        // SAFETY: an unnamed event with default rights. It starts signalled.
        Self { signal: unsafe { CreateEventW(null(), 1, 1, null()) }, results: None, bookmark: None }
    }
}
impl Drop for Windows {
    fn drop(&mut self) {
        self.results = None;
        // SAFETY: nothing uses the event any more.
        unsafe { CloseHandle(self.signal) };
    }
}

fn bookmark(xml: Option<&str>) -> Result<Evt, Fail> {
    let w = xml.map(wide);
    // SAFETY: null, or text that ends in zero.
    let h = unsafe { EvtCreateBookmark(w.as_ref().map_or(null(), |w| w.as_ptr())) };
    // A damaged place is treated like one that no longer exists.
    if h == 0 { Err(Fail::Lost) } else { Ok(Evt(h)) }
}

impl Log for Windows {
    fn open(&mut self, name: &str, from: &Place) -> Result<(), Fail> {
        self.results = None;
        let (mark, flags) = match from {
            Place::Oldest => (None, EvtSubscribeStartAtOldestRecord),
            // Strict: say so when the entry is gone, instead of quietly going on.
            Place::After(p) => (Some(bookmark(Some(p))?), EvtSubscribeStartAfterBookmark | EvtSubscribeStrict),
        };
        let w = wide(name);
        // SAFETY: all pointers and handles outlive the call.
        let h = unsafe { EvtSubscribe(0, self.signal, w.as_ptr(), null(), mark.as_ref().map_or(0, |m| m.0), null(), None, flags) };
        if h == 0 {
            return Err(fail(last()));
        }
        self.results = Some(Evt(h));
        self.bookmark = Some(match mark {
            Some(m) => m,
            None => bookmark(None)?,
        });
        Ok(())
    }

    fn newest(&mut self, name: &str) -> Result<Option<String>, Fail> {
        let w = wide(name);
        // SAFETY: as above. Handles are closed by their owners.
        unsafe {
            let q = EvtQuery(0, w.as_ptr(), null(), EvtQueryChannelPath | EvtQueryReverseDirection);
            if q == 0 {
                return Err(fail(last()));
            }
            let q = Evt(q);
            let (mut e, mut n) = ([0isize; 1], 0u32);
            if EvtNext(q.0, 1, e.as_mut_ptr(), 5000, 0, &mut n) == 0 {
                return match last() {
                    ERROR_NO_MORE_ITEMS => Ok(None),
                    c => Err(fail(c)),
                };
            }
            let e = Evt(e[0]);
            let b = bookmark(None)?;
            if EvtUpdateBookmark(b.0, e.0) == 0 {
                return Err(fail(last()));
            }
            render(b.0, EvtRenderBookmark).map(Some)
        }
    }

    fn next(&mut self, max: usize) -> Result<Vec<Raw>, Fail> {
        let (Some(results), Some(mark)) = (&self.results, &self.bookmark) else { return Err(Fail::Other("not open".into())) };
        let mut handles = vec![0isize; max.min(64)];
        let mut n = 0u32;
        // SAFETY: the buffer holds as many handles as we say. Each one is closed by its owner.
        unsafe {
            if EvtNext(results.0, handles.len() as u32, handles.as_mut_ptr(), 0, 0, &mut n) == 0 {
                return match last() {
                    // A subscription that has nothing new answers with either, depending on the Windows version.
                    ERROR_NO_MORE_ITEMS | ERROR_INVALID_OPERATION => {
                        ResetEvent(self.signal);
                        WaitForSingleObject(self.signal, 1000);
                        Ok(vec![])
                    }
                    ERROR_TIMEOUT => Ok(vec![]),
                    c => Err(fail(c)),
                };
            }
            let events: Vec<Evt> = handles[..n as usize].iter().map(|h| Evt(*h)).collect();
            let mut out: Vec<Raw> = Vec::with_capacity(events.len());
            for e in &events {
                let xml = render(e.0, EvtRenderEventXml).map_err(|f| if let Fail::Other(t) = f { t } else { format!("{f:?}") });
                // Making a place costs time, so only those are made that are used.
                if let (true, Some(r)) = (xml.is_err(), out.last_mut()) {
                    r.place = render(mark.0, EvtRenderBookmark)?;
                }
                if EvtUpdateBookmark(mark.0, e.0) == 0 {
                    return Err(fail(last()));
                }
                let place = if xml.is_err() { render(mark.0, EvtRenderBookmark)? } else { String::new() };
                out.push(Raw { xml, place });
            }
            if let Some(r) = out.last_mut() {
                r.place = render(mark.0, EvtRenderBookmark)?;
            }
            Ok(out)
        }
    }
}


/// Reads entries of a log that match a question, as XML. `take` says whether to go on.
#[cfg(feature = "dfir")]
pub fn past(name: &str, question: &str, take: &mut dyn FnMut(String) -> bool) -> Result<(), Fail> {
    let (w, q) = (wide(name), wide(question));
    // SAFETY: the texts end in zero, the buffer holds as many handles as we say, and each is closed by its owner.
    unsafe {
        let h = EvtQuery(0, w.as_ptr(), q.as_ptr(), EvtQueryChannelPath | EvtQueryReverseDirection);
        if h == 0 {
            return Err(fail(last()));
        }
        let results = Evt(h);
        loop {
            let (mut handles, mut n) = ([0isize; 32], 0u32);
            if EvtNext(results.0, 32, handles.as_mut_ptr(), 10_000, 0, &mut n) == 0 {
                return match last() {
                    ERROR_NO_MORE_ITEMS => Ok(()),
                    c => Err(fail(c)),
                };
            }
            let events: Vec<Evt> = handles[..n as usize].iter().map(|h| Evt(*h)).collect();
            for e in &events {
                // One that is damaged must not hide the rest.
                if render(e.0, EvtRenderEventXml).is_ok_and(|x| !take(x)) {
                    return Ok(());
                }
            }
        }
    }
}
