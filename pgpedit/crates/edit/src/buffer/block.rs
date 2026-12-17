// pgpedit: rectangular (block / column) selection.
//
// The block is stored in "line + visual column" coordinates. Columns are virtual,
// i.e. they may lie beyond the end of a line. Tabs and wide glyphs are measured
// exactly like the renderer does it, so the block matches what is on screen.
// While a block is active, word wrap is temporarily disabled (and restored afterwards),
// so that visual rows == logical lines.

use super::*;

/// Rectangular selection. `x` = visual column, `y` = logical line.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub(super) struct BlockSelection {
    pub anchor: Point,
    pub head: Point,
}

/// Size and position of the current block, for the status bar.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct BlockInfo {
    pub width: CoordType,
    pub height: CoordType,
    pub top: CoordType,
    pub left: CoordType,
}

impl TextBuffer {
    // ------------------------------------------------------------ state

    pub fn has_block(&self) -> bool {
        self.block.is_some()
    }

    /// Sticky "block selection" mode (menu toggle): Shift+arrows and the mouse select blocks.
    pub fn is_block_mode(&self) -> bool {
        self.block_mode
    }

    pub fn set_block_mode(&mut self, enabled: bool) {
        self.block_mode = enabled;
        if !enabled {
            self.block_drop();
        }
    }

    pub fn block_info(&self) -> Option<BlockInfo> {
        let (top, bot, l, r) = self.block_rect()?;
        Some(BlockInfo { width: r - l, height: bot - top + 1, top, left: l })
    }

    /// (top line, bottom line, left column, right column) — right is exclusive.
    pub(super) fn block_rect(&self) -> Option<(CoordType, CoordType, CoordType, CoordType)> {
        let b = self.block?;
        let [top, bot] = minmax(b.anchor.y, b.head.y);
        let [l, r] = minmax(b.anchor.x, b.head.x);
        Some((top, bot, l, r))
    }

    /// Removes the block (if any) and restores word wrap. The cursor stays where it is.
    pub fn block_drop(&mut self) -> bool {
        if self.block.take().is_none() {
            return false;
        }
        if self.block_restore_wrap {
            self.block_restore_wrap = false;
            self.word_wrap_enabled = true;
            self.width = 0; // Force a reflow on the next set_width().
            self.make_cursor_visible();
        }
        true
    }

    fn block_ensure_no_wrap(&mut self) {
        if self.word_wrap_enabled {
            self.word_wrap_enabled = false;
            self.block_restore_wrap = true;
            self.reflow_internal(true);
        }
    }

    fn last_line(&self) -> CoordType {
        self.cursor_move_to_offset_internal(self.cursor, self.text_length()).logical_pos.y
    }

    fn block_set(&mut self, anchor: Point, head: Point) {
        let last = self.last_line();
        let clamp = |p: Point| Point { x: p.x.max(0), y: p.y.clamp(0, last) };
        let anchor = clamp(anchor);
        let head = clamp(head);
        self.set_selection(None);
        self.undo_barrier();
        self.block = Some(BlockSelection { anchor, head });
        // Keep the real cursor as close to the head as the text allows.
        let c = self.block_col_cursor(head.y, head.x);
        self.set_cursor_internal(c);
        self.make_cursor_visible();
    }

    /// Converts a visual (screen) position to (column, line), before word wrap gets disabled.
    fn block_point_from_visual(&self, visual: Point) -> Point {
        if self.word_wrap_column > 0 {
            let c = self.cursor_move_to_visual_internal(self.cursor, visual);
            let extra = (visual.x - c.visual_pos.x).max(0);
            Point { x: c.column + extra, y: c.logical_pos.y }
        } else {
            visual
        }
    }

    fn block_cursor_point(&self) -> Point {
        Point { x: self.cursor.column, y: self.cursor.logical_pos.y }
    }

    /// Mouse down (Alt+click): start a new, empty block at the given visual position.
    pub fn block_begin_visual(&mut self, visual: Point) {
        let p = self.block_point_from_visual(visual);
        self.block_ensure_no_wrap();
        self.block_set(p, p);
    }

    /// Mouse drag / Alt+Shift+click: extend the block (or start one from the cursor).
    pub fn block_extend_visual(&mut self, visual: Point) {
        let p = self.block_point_from_visual(visual);
        let anchor = match self.block {
            Some(b) => b.anchor,
            None => {
                let c = self.block_cursor_point();
                self.block_ensure_no_wrap();
                c
            }
        };
        self.block_ensure_no_wrap();
        self.block_set(anchor, p);
    }

    /// Alt+Shift+arrows: move the block's head (or start a block from the cursor).
    pub fn block_move_head(&mut self, dx: CoordType, dy: CoordType) {
        let (anchor, head) = match self.block {
            Some(b) => (b.anchor, b.head),
            None => {
                let p = self.block_cursor_point();
                self.block_ensure_no_wrap();
                (p, p)
            }
        };
        self.block_set(anchor, Point { x: (head.x + dx).max(0), y: head.y + dy });
    }

    /// The head of the block in screen coordinates (used for the terminal cursor).
    pub(super) fn block_head(&self) -> Option<Point> {
        self.block.map(|b| b.head)
    }

    // ------------------------------------------------------------ measuring

    /// First grapheme boundary at a visual column >= `col` on line `y`,
    /// or the end of the line if it is shorter. Word wrap must be off.
    fn block_col_cursor(&self, y: CoordType, col: CoordType) -> Cursor {
        let start = self.goto_line_start(self.cursor, y);
        let mut c = self.cursor_move_to_visual_internal(start, Point { x: col, y });
        if c.logical_pos.y != y {
            return self.goto_line_start(c, y);
        }
        if c.column < col {
            let n = self.cursor_move_to_logical_internal(
                c,
                Point { x: c.logical_pos.x + 1, y },
            );
            if n.logical_pos.y == y && n.offset > c.offset {
                c = n;
            }
        }
        c
    }

    /// Byte range of the block on line `y`.
    fn block_line_range(&self, y: CoordType, l: CoordType, r: CoordType) -> (Cursor, Cursor) {
        let a = self.block_col_cursor(y, l);
        let b = if r > l { self.block_col_cursor(y, r) } else { a };
        let b = if b.offset < a.offset { a } else { b };
        (a, b)
    }

    // ------------------------------------------------------------ copy / delete

    /// The block's text, one line per row, trailing whitespace removed.
    fn block_text(&self) -> Vec<u8> {
        let mut out = Vec::new();
        let Some((top, bot, l, r)) = self.block_rect() else { return out };
        for y in top..=bot {
            let (a, b) = self.block_line_range(y, l, r);
            let mut line = Vec::new();
            self.buffer.extract_raw(a.offset..b.offset, &mut line, 0);
            while matches!(line.last(), Some(b' ' | b'\t' | b'\r' | b'\n')) {
                line.pop();
            }
            if y > top {
                out.extend_from_slice(self.newline_format.as_str().as_bytes());
            }
            out.extend_from_slice(&line);
        }
        out
    }

    /// Ctrl+C / Ctrl+X on a block.
    pub fn block_copy(&mut self, clipboard: &mut Clipboard, cut: bool) {
        if self.block.is_none() {
            return;
        }
        let text = self.block_text();
        clipboard.write_block(text);
        if cut {
            self.edit_begin_grouping();
            self.block_delete_columns();
            self.edit_end_grouping();
        }
    }

    /// Deletes the block's columns from all lines; the block becomes zero-width at its left edge.
    fn block_delete_columns(&mut self) {
        let Some((top, bot, l, r)) = self.block_rect() else { return };
        if r > l {
            for y in (top..=bot).rev() {
                let (a, b) = self.block_line_range(y, l, r);
                if b.offset > a.offset {
                    self.set_cursor_internal(a);
                    self.edit_begin(HistoryType::Delete, a);
                    self.edit_delete(b);
                    self.edit_end();
                }
            }
        }
        let b = self.block.unwrap();
        let anchor = Point { x: l, y: b.anchor.y };
        let head = Point { x: l, y: b.head.y };
        self.block = Some(BlockSelection { anchor, head });
        let c = self.block_col_cursor(head.y, head.x);
        self.set_cursor_internal(c);
    }

    /// Del (`dir > 0`) / Backspace (`dir < 0`).
    /// Non-empty block: delete it. Zero-width block: delete one character on every line.
    pub fn block_delete(&mut self, dir: CoordType) {
        let Some((top, bot, l, r)) = self.block_rect() else { return };
        self.edit_begin_grouping();
        if r > l {
            self.block_delete_columns();
        } else {
            let mut new_col = l;
            let mut first = true;
            for y in (top..=bot).rev() {
                let at = self.block_col_cursor(y, l);
                if at.column != l {
                    continue; // Line too short, or a wide glyph straddles the column.
                }
                let (a, b) = if dir < 0 {
                    if at.logical_pos.x == 0 {
                        continue;
                    }
                    let a = self.cursor_move_to_logical_internal(
                        at,
                        Point { x: at.logical_pos.x - 1, y },
                    );
                    (a, at)
                } else {
                    let b = self.cursor_move_to_logical_internal(
                        at,
                        Point { x: at.logical_pos.x + 1, y },
                    );
                    if b.logical_pos.y != y {
                        continue;
                    }
                    (at, b)
                };
                if b.offset <= a.offset {
                    continue;
                }
                if dir < 0 && first {
                    new_col = a.column;
                    first = false;
                }
                self.set_cursor_internal(a);
                self.edit_begin(HistoryType::Delete, a);
                self.edit_delete(b);
                self.edit_end();
            }
            if dir < 0 && first {
                new_col = (l - 1).max(0);
            }
            let b = self.block.unwrap();
            self.block = Some(BlockSelection {
                anchor: Point { x: new_col, y: b.anchor.y },
                head: Point { x: new_col, y: b.head.y },
            });
            let c = self.block_col_cursor(b.head.y, new_col);
            self.set_cursor_internal(c);
        }
        self.edit_end_grouping();
    }

    // ------------------------------------------------------------ typing / paste

    /// Inserts `text` at column `col` of line `y`, padding short lines with spaces.
    /// Returns the column right after the inserted text.
    fn block_insert_at(&mut self, y: CoordType, col: CoordType, text: &[u8]) -> CoordType {
        let at = self.block_col_cursor(y, col);
        if text.is_empty() {
            return at.column;
        }
        let mut data = Vec::with_capacity(text.len() + 8);
        if at.column < col {
            data.resize((col - at.column) as usize, b' ');
        }
        data.extend_from_slice(text);
        self.write(&data, at, true);
        self.cursor.column
    }

    /// Typed text / Tab: goes into every line of the block (replacing a non-empty block).
    pub fn block_write(&mut self, text: &[u8]) {
        let Some((top, bot, l, _)) = self.block_rect() else { return };
        if text.is_empty() {
            return;
        }
        self.edit_begin_grouping();
        self.block_delete_columns();

        let text: Vec<u8> = if text == b"\t" && !self.indent_with_tabs {
            vec![b' '; self.tab_size_eval(l) as usize]
        } else {
            text.to_vec()
        };

        let mut new_col = l;
        for y in top..=bot {
            let c = self.block_insert_at(y, l, &text);
            if y == top {
                new_col = c;
            }
        }
        self.edit_end_grouping();

        let b = self.block.unwrap();
        self.block = Some(BlockSelection {
            anchor: Point { x: new_col, y: b.anchor.y },
            head: Point { x: new_col, y: b.head.y },
        });
        let c = self.block_col_cursor(b.head.y, new_col);
        self.set_cursor_internal(c);
        self.make_cursor_visible();
    }

    /// Column paste. With a block: replaces it, starting at its top-left corner.
    /// Without: inserts at the cursor. Missing lines are appended at the end of the file.
    pub fn block_paste(&mut self, clipboard: &Clipboard) {
        let data = clipboard.read();
        if data.is_empty() {
            return;
        }
        let mut lines: Vec<&[u8]> = Vec::new();
        {
            let mut off = 0;
            while off <= data.len() {
                let end = memchr2(b'\r', b'\n', data, off);
                lines.push(&data[off..end]);
                if end >= data.len() {
                    break;
                }
                off = end + 1;
                if data[end] == b'\r' && off < data.len() && data[off] == b'\n' {
                    off += 1;
                }
                if off >= data.len() {
                    break; // Trailing newline: no extra empty row.
                }
            }
        }
        if lines.is_empty() {
            return;
        }

        self.edit_begin_grouping();
        let (top, col) = if self.block.is_some() {
            self.block_delete_columns();
            let (top, _, l, _) = self.block_rect().unwrap();
            (top, l)
        } else {
            self.block_ensure_no_wrap();
            (self.cursor.logical_pos.y, self.cursor.column)
        };

        let need_last = top + lines.len() as CoordType - 1;
        let last = self.last_line();
        if need_last > last {
            let end = self.cursor_move_to_offset_internal(self.cursor, self.text_length());
            let nl = self.newline_format.as_str().as_bytes();
            let mut add = Vec::new();
            for _ in 0..(need_last - last) {
                add.extend_from_slice(nl);
            }
            self.write(&add, end, true);
        }

        let mut end_col = col;
        for (i, line) in lines.iter().enumerate() {
            let y = top + i as CoordType;
            end_col = self.block_insert_at(y, col, line);
        }
        self.edit_end_grouping();

        self.block = None;
        let restore = std::mem::take(&mut self.block_restore_wrap);
        let c = self.block_col_cursor(need_last, end_col);
        self.set_cursor_internal(c);
        if restore {
            self.word_wrap_enabled = true;
            self.width = 0;
        }
        self.make_cursor_visible();
    }

    // ------------------------------------------------------------ rendering

    /// Paints the block highlight. Called at the end of `render()`.
    pub(super) fn render_block(
        &self,
        origin: Point,
        destination: Rect,
        focused: bool,
        fb: &mut Framebuffer,
    ) {
        let Some((top, bot, l, r)) = self.block_rect() else { return };
        let text_left = destination.left + self.margin_width;
        let text_width = destination.width() - self.margin_width;
        let zero = r == l;
        let (cl, cr) = if zero { (l, l + 1) } else { (l, r) };
        let left = text_left + cl.max(origin.x) - origin.x;
        let right = text_left + cr.min(origin.x + text_width) - origin.x;
        if left >= right {
            return;
        }

        let mut bg = fb
            .indexed(IndexedColor::Foreground)
            .oklab_blend(fb.indexed_alpha(IndexedColor::BrightBlue, 1, 2));
        if zero {
            bg = fb.indexed_alpha(IndexedColor::BrightBlue, 1, 2);
        }
        if !focused {
            bg = bg.oklab_blend(fb.indexed_alpha(IndexedColor::Background, 1, 2));
        }
        let fg = fb.contrasted(bg);

        let y0 = top.max(origin.y);
        let y1 = (bot + 1).min(origin.y + destination.height());
        if y0 >= y1 {
            return;
        }
        let rect = Rect {
            left,
            top: destination.top + y0 - origin.y,
            right,
            bottom: destination.top + y1 - origin.y,
        };
        fb.blend_bg(rect, bg);
        if !zero {
            fb.blend_fg(rect, fg);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn buf(text: &str) -> TextBuffer {
        let mut tb = TextBuffer::new(true).unwrap();
        tb.set_insert_final_newline(false);
        tb.write_raw(text.as_bytes());
        tb.cursor_move_to_offset(0);
        tb
    }

    fn block(tb: &mut TextBuffer, a: (i32, i32), b: (i32, i32)) {
        tb.block_begin_visual(Point { x: a.0 as CoordType, y: a.1 as CoordType });
        tb.block_extend_visual(Point { x: b.0 as CoordType, y: b.1 as CoordType });
    }

    #[test]
    fn copy_cut_undo() {
        let src = "abcdef\nab\nabcdefgh\n";
        let mut tb = buf(src);
        let mut cb = Clipboard::default();
        block(&mut tb, (1, 0), (4, 2));
        assert_eq!(tb.block_info().unwrap(), BlockInfo { width: 3, height: 3, top: 0, left: 1 });
        tb.block_copy(&mut cb, false);
        assert_eq!(cb.read(), b"bcd\nb\nbcd");
        assert!(cb.is_block());
        tb.block_copy(&mut cb, true);
        assert_eq!(tb.text_string(), "aef\na\naefgh\n");
        tb.undo();
        assert_eq!(tb.text_string(), src);
        assert!(!tb.has_block());
    }

    #[test]
    fn type_into_zero_width() {
        let src = "abcdef\nab\nabcdefgh";
        let mut tb = buf(src);
        block(&mut tb, (3, 0), (3, 2));
        tb.block_write(b">");
        tb.block_write(b" ");
        assert_eq!(tb.text_string(), "abc> def\nab > \nabc> defgh");
        assert_eq!(tb.block_info().unwrap().left, 5);
        tb.undo();
        assert_eq!(tb.text_string(), "abc>def\nab >\nabc>defgh");
        tb.undo();
        assert_eq!(tb.text_string(), src);
    }

    #[test]
    fn replace_block_by_typing_and_tab() {
        let mut tb = buf("1234\n1234");
        block(&mut tb, (1, 0), (3, 1));
        tb.block_write(b"X");
        assert_eq!(tb.text_string(), "1X4\n1X4");
        tb.block_write(b"\t"); // col 2 -> next tab stop 4
        assert_eq!(tb.text_string(), "1X  4\n1X  4");
    }

    #[test]
    fn delete_zero_width_both_directions() {
        let mut tb = buf("abcd\nab\nabcd");
        block(&mut tb, (2, 0), (2, 2));
        tb.block_delete(-1);
        assert_eq!(tb.text_string(), "acd\na\nacd");
        assert_eq!(tb.block_info().unwrap().left, 1);
        tb.block_delete(1);
        assert_eq!(tb.text_string(), "ad\na\nad");
        tb.undo();
        assert_eq!(tb.text_string(), "acd\na\nacd");
    }

    #[test]
    fn paste_column_extends_file() {
        let mut tb = buf("aa\nbb");
        let mut cb = Clipboard::default();
        cb.write_block(b"X\nY\nZ".to_vec());
        tb.cursor_move_to_logical(Point { x: 1, y: 1 });
        tb.block_paste(&cb);
        assert_eq!(tb.text_string(), "aa\nbXb\n Y\n Z");
        tb.undo();
        assert_eq!(tb.text_string(), "aa\nbb");
    }

    #[test]
    fn paste_over_block_and_plain_clipboard() {
        let mut tb = buf("12345\n12345");
        let mut cb = Clipboard::default();
        cb.write(b"ab\ncd".to_vec());
        assert!(!cb.is_block());
        block(&mut tb, (1, 0), (3, 1));
        tb.block_paste(&cb);
        assert_eq!(tb.text_string(), "1ab45\n1cd45");
        // Same text arriving via terminal paste with CRLF is still recognized as our block.
        cb.write_block(b"ab\ncd".to_vec());
        cb.write(b"ab\r\ncd\r\n".to_vec());
        assert!(cb.is_block());
    }

    #[test]
    fn tabs_count_as_visual_columns() {
        let mut tb = buf("\tx1\n\ty2");
        let mut cb = Clipboard::default();
        block(&mut tb, (4, 0), (5, 1));
        tb.block_copy(&mut cb, false);
        assert_eq!(cb.read(), b"x\ny");
        // Block inside a tab: the tab starts before the block, so it is not part of it.
        block(&mut tb, (2, 0), (5, 1));
        tb.block_copy(&mut cb, false);
        assert_eq!(cb.read(), b"x\ny");
    }

    #[test]
    fn trailing_spaces_not_copied_and_cyrillic() {
        let mut tb = buf("Привіт  \nСвіт");
        let mut cb = Clipboard::default();
        block(&mut tb, (3, 0), (8, 1));
        tb.block_copy(&mut cb, false);
        assert_eq!(String::from_utf8_lossy(cb.read()), "віт\nт");
    }

    #[test]
    fn word_wrap_is_restored() {
        let mut tb = buf("abc\ndef");
        tb.set_word_wrap(true);
        tb.set_width(40);
        block(&mut tb, (0, 0), (1, 1));
        assert!(!tb.is_word_wrap_enabled());
        tb.block_drop();
        assert!(tb.is_word_wrap_enabled());
    }
}
