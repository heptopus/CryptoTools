// pgpedit: "Крипто" menu, PIN dialog, message box and the transparent *.asc mode.

use edit::framebuffer::IndexedColor;
use edit::helpers::*;
use edit::input::{kbmod, vk};
use edit::tui::*;

use crate::gpg;
use crate::localization::*;
use crate::state::*;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum CryptoAction {
    Encrypt,
    Decrypt,
    Sign,
    Verify,
    Strip,
    InsertPublicKey,
    Info,
    Lock,
    /// Decrypt a freshly opened encrypted *.asc document in place.
    OpenAsc,
}

impl CryptoAction {
    fn needs_key(self) -> bool {
        matches!(self, Self::Decrypt | Self::Sign | Self::OpenAsc)
    }
}

// ------------------------------------------------------------------ menu

pub fn draw_menu_crypto(ctx: &mut Context, state: &mut State) {
    let has_doc = state.documents.active().is_some();
    let mut act = None;

    if has_doc {
        if ctx.menubar_menu_button("Зашифрувати", 'E', kbmod::CTRL | vk::E) {
            act = Some(CryptoAction::Encrypt);
        }
        if ctx.menubar_menu_button("Розшифрувати", 'D', kbmod::CTRL | vk::D) {
            act = Some(CryptoAction::Decrypt);
        }
        if ctx.menubar_menu_button("Підписати", 'S', kbmod::CTRL_SHIFT | vk::G) {
            act = Some(CryptoAction::Sign);
        }
        if ctx.menubar_menu_button("Перевірити підпис", 'V', kbmod::CTRL_SHIFT | vk::K) {
            act = Some(CryptoAction::Verify);
        }
        if ctx.menubar_menu_button("Прибрати підпис", 'R', vk::NULL) {
            act = Some(CryptoAction::Strip);
        }
        if ctx.menubar_menu_button("Вставити мій публічний ключ", 'P', vk::NULL) {
            act = Some(CryptoAction::InsertPublicKey);
        }
    }
    if ctx.menubar_menu_button("Про ключі…", 'I', vk::NULL) {
        act = Some(CryptoAction::Info);
    }
    if ctx.menubar_menu_button("Заблокувати (забути PIN)", 'L', kbmod::CTRL_SHIFT | vk::L) {
        act = Some(CryptoAction::Lock);
    }
    ctx.menubar_menu_end();

    if let Some(a) = act {
        request(ctx, state, a);
    }
}

/// Keyboard shortcuts outside of the menu. Returns true if consumed.
pub fn handle_shortcut(ctx: &mut Context, state: &mut State, key: edit::input::InputKey) -> bool {
    let a = if key == kbmod::CTRL | vk::E {
        CryptoAction::Encrypt
    } else if key == kbmod::CTRL | vk::D {
        CryptoAction::Decrypt
    } else if key == kbmod::CTRL_SHIFT | vk::G {
        CryptoAction::Sign
    } else if key == kbmod::CTRL_SHIFT | vk::K {
        CryptoAction::Verify
    } else if key == kbmod::CTRL_SHIFT | vk::L {
        CryptoAction::Lock
    } else {
        return false;
    };
    if a != CryptoAction::Lock && state.documents.active().is_none() {
        return false;
    }
    request(ctx, state, a);
    true
}

/// Runs `a` now, or after the PIN dialog if the key is still locked.
pub fn request(ctx: &mut Context, state: &mut State, a: CryptoAction) {
    // No crypto on a rectangular selection (it isn't a meaningful piece of text).
    if !matches!(a, CryptoAction::Info | CryptoAction::Lock | CryptoAction::OpenAsc)
        && state.documents.active().is_some_and(|d| d.buffer.borrow().has_block())
    {
        message(
            state,
            "Блочне виділення",
            "Криптографічні операції недоступні, поки виділено блок.\n\nЗніміть блочне виділення (Esc) і повторіть.",
        );
        ctx.needs_rerender();
        return;
    }
    if let Err(e) = gpg::keyring() {
        message(state, "Ключі", &e);
        return;
    }
    if a.needs_key() && gpg::is_demo() {
        // Demo: no private key. A freshly opened *.asc simply stays encrypted.
        message(state, "Демо-версія", &gpg::demo_message());
        ctx.needs_rerender();
        return;
    }
    if a.needs_key() && !gpg::try_unlock_without_pin() {
        state.gpg_pending = Some(a);
        state.gpg_pin.clear();
        state.gpg_pin_error.clear();
    } else {
        execute(state, a);
    }
    ctx.needs_rerender();
}

/// Called every frame: starts the PIN flow for a freshly opened encrypted *.asc.
pub fn check_open_asc(ctx: &mut Context, state: &mut State) {
    if state.gpg_pending.is_some() || state.gpg_message.is_some() {
        return;
    }
    let Some(doc) = state.documents.active_mut() else { return };
    if !doc.gpg_needs_unlock {
        return;
    }
    doc.gpg_needs_unlock = false;
    request(ctx, state, CryptoAction::OpenAsc);
}

fn message(state: &mut State, title: &str, text: &str) {
    state.gpg_message = Some((title.to_string(), text.to_string()));
}

// ------------------------------------------------------------------ actions

/// Selection (if any) or the whole document.
fn take_target(tb: &mut edit::buffer::TextBuffer) -> (String, bool) {
    if let Some(sel) = tb.extract_user_selection(false) {
        (String::from_utf8_lossy(&sel).into_owned(), true)
    } else {
        (tb.text_string(), false)
    }
}

fn replace_target(tb: &mut edit::buffer::TextBuffer, is_sel: bool, text: &str) {
    if !is_sel {
        tb.select_all();
    }
    tb.write_raw(text.as_bytes());
    if !is_sel {
        tb.cursor_move_to_logical(Point { x: 0, y: 0 });
    }
}

fn execute(state: &mut State, a: CryptoAction) {
    let mut msg: Option<(&str, String)> = None;

    match a {
        CryptoAction::Info => {
            msg = Some(("Про ключі", gpg::key_summary().unwrap_or_else(|e| e)));
        }
        CryptoAction::Lock => {
            gpg::forget_passphrase();
            msg = Some(("Блокування", "Ключ заблоковано. PIN буде запитано знову.".into()));
        }
        _ => {
            let Some(doc) = state.documents.active_mut() else { return };
            let mut tb = doc.buffer.borrow_mut();
            match a {
                CryptoAction::OpenAsc => {
                    let text = tb.text_string();
                    match gpg::decrypt(text.as_bytes()) {
                        Ok(d) => {
                            tb.replace_content_clean(&String::from_utf8_lossy(&d.data));
                            drop(tb);
                            doc.gpg_asc = true;
                        }
                        Err(e) => {
                            msg = Some(("Розшифрування", format!("{e}\n\nФайл показано як є (зашифрованим).")));
                        }
                    }
                }
                CryptoAction::Encrypt => {
                    let (text, is_sel) = take_target(&mut tb);
                    if text.is_empty() {
                        msg = Some(("Шифрування", "Нема що шифрувати.".into()));
                    } else if gpg::is_whole_message(&text) {
                        msg = Some(("Шифрування", "Текст уже зашифровано.".into()));
                    } else {
                        match gpg::encrypt_text(&text) {
                            Ok(enc) => replace_target(&mut tb, is_sel, &enc),
                            Err(e) => msg = Some(("Шифрування", e)),
                        }
                    }
                }
                CryptoAction::Decrypt => {
                    let (text, is_sel) = take_target(&mut tb);
                    let blocks = if is_sel || gpg::is_whole_message(&text) {
                        vec![0..text.len()]
                    } else {
                        gpg::find_blocks(&text, gpg::MSG_BEGIN, gpg::MSG_END)
                    };
                    if blocks.is_empty() {
                        msg = Some(("Розшифрування", "У тексті не знайдено PGP-повідомлення.".into()));
                    } else {
                        let mut out = String::with_capacity(text.len());
                        let mut last = 0;
                        let mut ok = 0;
                        let mut first_err = None;
                        for r in &blocks {
                            out.push_str(&text[last..r.start]);
                            match gpg::decrypt(text[r.clone()].as_bytes()) {
                                Ok(d) => {
                                    out.push_str(&String::from_utf8_lossy(&d.data));
                                    ok += 1;
                                }
                                Err(e) => {
                                    out.push_str(&text[r.clone()]);
                                    first_err.get_or_insert(e);
                                }
                            }
                            last = r.end;
                        }
                        out.push_str(&text[last..]);
                        if ok > 0 {
                            replace_target(&mut tb, is_sel, &out);
                        }
                        if let Some(e) = first_err {
                            msg = Some((
                                "Розшифрування",
                                format!("Розшифровано {ok} з {} блок(ів).\n\n{e}", blocks.len()),
                            ));
                        }
                    }
                }
                CryptoAction::Sign => {
                    let (text, is_sel) = take_target(&mut tb);
                    match gpg::clearsign(&text) {
                        Ok(s) => replace_target(&mut tb, is_sel, &s),
                        Err(e) => msg = Some(("Підписання", e)),
                    }
                }
                CryptoAction::Verify => {
                    let (text, _) = take_target(&mut tb);
                    msg = Some(("Перевірка підпису", match gpg::verify_cleartext(&text) {
                        Ok((reports, _)) if reports.is_empty() => "Підписів не знайдено.".into(),
                        Ok((reports, _)) => reports
                            .iter()
                            .map(|r| {
                                if r.ok {
                                    format!(
                                        "✅ Підпис ДІЙСНИЙ\nПідписав: {}\nВідбиток: {}\nСтворено: {}",
                                        r.signer, r.fingerprint, r.created
                                    )
                                } else {
                                    format!("❌ Підпис НЕДІЙСНИЙ або ключ невідомий\nKey ID: {}", r.key_id)
                                }
                            })
                            .collect::<Vec<_>>()
                            .join("\n\n"),
                        Err(e) => e,
                    }));
                }
                CryptoAction::Strip => {
                    let (text, is_sel) = take_target(&mut tb);
                    match gpg::strip_cleartext(&text) {
                        Ok(t) => replace_target(&mut tb, is_sel, &t),
                        Err(e) => msg = Some(("Прибрати підпис", e)),
                    }
                }
                CryptoAction::InsertPublicKey => match gpg::public_key_armored() {
                    Ok(k) => tb.write_raw(k.as_bytes()),
                    Err(e) => msg = Some(("Публічний ключ", e)),
                },
                CryptoAction::Info | CryptoAction::Lock => unreachable!(),
            }
        }
    }

    if let Some((t, m)) = msg {
        message(state, t, &m);
    }
}

// ------------------------------------------------------------------ dialogs

pub fn draw_pin_dialog(ctx: &mut Context, state: &mut State) {
    let Some(pending) = state.gpg_pending else { return };
    let mut submit = false;
    let mut cancel = false;

    let label = if gpg::gate_configured() { "Введіть PIN:" } else { "Пасфраза від ключа:" };

    ctx.modal_begin("gpg-pin", &format!("🔐 {}", crate::gpg::app_name()));
    {
        ctx.block_begin("content");
        ctx.inherit_focus();
        ctx.attr_padding(Rect::three(1, 2, 1));
        {
            ctx.label("prompt", label);

            if ctx.editline_masked("pin", &mut state.gpg_pin) {
                state.gpg_pin_error.clear();
            }
            ctx.attr_intrinsic_size(Size { width: 30, height: 1 });
            ctx.steal_focus();
            if ctx.consume_shortcut(vk::RETURN) {
                submit = true;
            }

            if !state.gpg_pin_error.is_empty() {
                ctx.label("error", &state.gpg_pin_error);
                ctx.attr_foreground_rgba(ctx.indexed(IndexedColor::BrightRed));
            }

            ctx.table_begin("choices");
            ctx.attr_padding(Rect::three(1, 0, 0));
            ctx.attr_position(Position::Center);
            ctx.table_set_cell_gap(Size { width: 2, height: 0 });
            {
                ctx.table_next_row();
                if ctx.button("ok", loc(LocId::Ok), ButtonStyle::default()) {
                    submit = true;
                }
                if ctx.button("cancel", loc(LocId::Cancel), ButtonStyle::default()) {
                    cancel = true;
                }
            }
            ctx.table_end();
        }
        ctx.block_end();
    }
    cancel |= ctx.modal_end();

    if submit {
        if state.gpg_pin.is_empty() {
            state.gpg_pin_error = "Введіть PIN".into();
        } else {
            match gpg::unlock(&state.gpg_pin) {
                Ok(()) => {
                    state.gpg_pending = None;
                    state.gpg_pin.clear();
                    execute(state, pending);
                }
                Err(e) => {
                    state.gpg_pin_error = e;
                    state.gpg_pin.clear();
                }
            }
        }
        ctx.needs_rerender();
    } else if cancel {
        state.gpg_pending = None;
        state.gpg_pin.clear();
        state.gpg_pin_error.clear();
        ctx.needs_rerender();
    }
}

pub fn draw_message(ctx: &mut Context, state: &mut State) {
    let Some((title, text)) = &state.gpg_message else { return };
    let mut done = false;

    ctx.modal_begin("gpg-msg", title);
    {
        ctx.block_begin("content");
        ctx.inherit_focus();
        ctx.attr_padding(Rect::three(1, 2, 1));
        {
            for (i, line) in text.lines().enumerate() {
                ctx.next_block_id_mixin(i as u64);
                ctx.label("line", if line.is_empty() { " " } else { line });
                ctx.attr_overflow(Overflow::TruncateTail);
            }

            ctx.block_begin("choices");
            ctx.inherit_focus();
            ctx.attr_padding(Rect::three(1, 0, 0));
            ctx.attr_position(Position::Center);
            {
                if ctx.button("ok", loc(LocId::Ok), ButtonStyle::default()) {
                    done = true;
                }
                ctx.inherit_focus();
            }
            ctx.block_end();
        }
        ctx.block_end();
    }
    done |= ctx.modal_end();

    if done {
        state.gpg_message = None;
        ctx.needs_rerender();
    }
}
