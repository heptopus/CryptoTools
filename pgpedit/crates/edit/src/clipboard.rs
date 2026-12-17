// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Clipboard facilities for the editor.

/// The builtin, internal clipboard of the editor.
///
/// This is useful particularly when the terminal doesn't support
/// OSC 52 or when the clipboard contents are huge (e.g. 1GiB).
#[derive(Default)]
pub struct Clipboard {
    data: Vec<u8>,
    line_copy: bool,
    /// pgpedit: the last block copied in this editor (normalized), for column paste.
    block_data: Option<Vec<u8>>,
    wants_host_sync: bool,
}

impl Clipboard {
    /// If true, we should emit a OSC 52 sequence to sync the clipboard
    /// with the hosting terminal.
    pub fn wants_host_sync(&self) -> bool {
        self.wants_host_sync
    }

    /// Call this once the clipboard has been synchronized with the host.
    pub fn mark_as_synchronized(&mut self) {
        self.wants_host_sync = false;
    }

    /// The editor has a special behavior when you have no selection and press
    /// Ctrl+C: It copies the current line to the clipboard. Then, when you
    /// paste it, it inserts the line at *the start* of the current line.
    /// This effectively prepends the current line with the copied line.
    /// `clipboard_line_start` is true in that case.
    pub fn is_line_copy(&self) -> bool {
        self.line_copy
    }

    /// Returns the current contents of the clipboard.
    pub fn read(&self) -> &[u8] {
        &self.data
    }

    /// Fill the clipboard with the given data.
    pub fn write(&mut self, data: Vec<u8>) {
        if !data.is_empty() {
            self.data = data;
            self.line_copy = false;
            self.wants_host_sync = true;
        }
    }

    /// pgpedit: fill the clipboard with a rectangular block.
    pub fn write_block(&mut self, data: Vec<u8>) {
        self.block_data = Some(normalize_newlines(&data));
        self.data = data;
        self.line_copy = false;
        self.wants_host_sync = true;
    }

    /// pgpedit: true if the clipboard still holds the block we copied last
    /// (also when it came back from the terminal as a paste).
    pub fn is_block(&self) -> bool {
        match &self.block_data {
            Some(b) => {
                let mut d = normalize_newlines(&self.data);
                while d.last() == Some(&b'\n') {
                    d.pop();
                }
                !d.is_empty() && &d == b
            }
            None => false,
        }
    }

    /// See [`Clipboard::is_line_copy`].
    pub fn write_was_line_copy(&mut self, line_copy: bool) {
        self.line_copy = line_copy;
    }
}

fn normalize_newlines(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    let mut i = 0;
    while i < data.len() {
        let c = data[i];
        if c == b'\r' {
            out.push(b'\n');
            if i + 1 < data.len() && data[i + 1] == b'\n' {
                i += 1;
            }
        } else {
            out.push(c);
        }
        i += 1;
    }
    out
}
