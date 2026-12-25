//! Native egui passes without a GPU, saved preferences, global shortcuts or
//! real clipboard access. Hit targets are found in rendered text, not pixels.
use super::*;
use egui::{Event as Input, Key, Modifiers, Pos2};

struct WindowTest {
    ctx: Context,
    app: App,
    size: egui::Vec2,
    time: f64,
}

impl WindowTest {
    fn new(backend: &str) -> Self {
        let ctx = Context::default();
        let options =
            Options::parse([backend, "--no-save", "--no-tray", "--lang", "en"].map(Into::into))
                .unwrap();
        let app = App::new(&ctx, options, Rc::new(Cell::new(false)));
        let mut window = Self {
            ctx,
            app,
            size: layout::INITIAL.into(),
            time: 0.,
        };
        window.until(|app| {
            app.store.catalog_version > 0 && app.store.ready_settings && !app.store.loading()
        });
        window.frame(vec![]);
        window
    }

    fn frame(&mut self, events: Vec<Input>) -> egui::FullOutput {
        self.time += 0.05;
        let input = egui::RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, self.size)),
            time: Some(self.time),
            modifiers: events
                .iter()
                .find_map(|e| match e {
                    Input::Key { modifiers, .. } => Some(*modifiers),
                    _ => None,
                })
                .unwrap_or_default(),
            events,
            ..Default::default()
        };
        self.ctx.run(input, |ctx| self.app.frame(ctx))
    }

    fn until(&mut self, ready: impl Fn(&App) -> bool) {
        let end = Instant::now() + Duration::from_secs(6);
        while !ready(&self.app) {
            assert!(
                Instant::now() < end,
                "timeout at {:?}, issue {:?}, dialog {:?}",
                self.app.store.link.phase,
                self.app.store.issue,
                self.app.dialog_issue
            );
            self.frame(vec![]);
            std::thread::yield_now();
        }
    }

    fn key(&mut self, key: Key, modifiers: Modifiers) {
        let key_event = |pressed| Input::Key {
            key,
            physical_key: None,
            pressed,
            repeat: false,
            modifiers,
        };
        self.frame(vec![key_event(true)]);
        self.frame(vec![key_event(false)]);
    }

    #[track_caller]
    fn text(&mut self, label: &str) -> Pos2 {
        self.frame(vec![]);
        let output = self.frame(vec![]);
        let visible = Rect::from_min_size(Pos2::ZERO, self.size);
        output
            .shapes
            .iter()
            .rev()
            .find_map(|item| {
                if let egui::Shape::Text(t) = &item.shape
                    && t.galley.text() == label
                {
                    let rect = Rect::from_min_size(t.pos, t.galley.size());
                    let point = rect.center();
                    if visible.contains(point) && item.clip_rect.contains(point) {
                        return Some(point);
                    }
                }
                None
            })
            .unwrap_or_else(|| panic!("missing visible label {label} at {:?}", self.size))
    }

    #[track_caller]
    fn click(&mut self, label: &str) {
        let pos = self.text(label);
        self.click_at(pos);
    }

    fn click_at(&mut self, pos: Pos2) {
        let mouse = |pressed| Input::PointerButton {
            pos,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: Modifiers::NONE,
        };
        self.frame(vec![Input::PointerMoved(pos)]);
        self.frame(vec![mouse(true)]);
        self.frame(vec![mouse(false)]);
        self.frame(vec![Input::PointerGone]);
    }
}

#[test]
fn keyboard_navigation_and_picker_use_current_snapshot() {
    let mut w = WindowTest::new("--mock");
    w.key(Key::Num2, Modifiers::COMMAND);
    assert!(w.app.page == Page::Profiles);
    w.key(Key::F, Modifiers::COMMAND);
    w.frame(vec![Input::Text("Riga".into())]);
    assert_eq!(w.app.catalog.index.rows.len(), 1);
    w.key(Key::Num1, Modifiers::COMMAND);
    w.key(Key::K, Modifiers::COMMAND);
    assert!(matches!(w.app.dialog, Some(Dialog::Server(_))));
    w.frame(vec![Input::Text("Helsinki".into())]);
    w.key(Key::Enter, Modifiers::NONE);
    assert!(w.app.dialog.is_none());
    assert_eq!(w.app.store.current().unwrap().name, "Helsinki");
    assert_eq!(w.app.store.link.phase, Phase::Idle);
    w.click("Connect");
    w.until(|a| a.store.link.phase == Phase::Online);
    w.text("Connected");
    w.key(Key::E, Modifiers::COMMAND);
    assert!(matches!(w.app.dialog, Some(Dialog::Exception(_))));
    w.key(Key::Num5, Modifiers::COMMAND);
    assert!(w.app.page == Page::Home);
    w.key(Key::Escape, Modifiers::NONE);
    assert!(w.app.dialog.is_none());
    w.click("Disconnect");
    w.until(|a| a.store.link.phase == Phase::Idle);
}

#[test]
fn compact_exception_keeps_confirmation_visible_and_can_cancel_restart() {
    let mut w = WindowTest::new("--mock");
    w.size = layout::MIN.into();
    w.app.prefs.lang = Lang::Ru;
    w.app.prefs.theme = Appearance::Dark;
    w.app.prefs.theme_preset = "apple-dark".into();
    w.app.toggle(&w.ctx);
    w.until(|a| a.store.link.phase == Phase::Online);
    w.app.exception(None, Some("music.example.net".into()));
    // The first layout queues the coverage check. Waiting before that
    // frame can click the disabled button while the reply is still in flight.
    w.frame(vec![]);
    w.until(|a| !a.store.pending(Purpose::Coverage(1)));
    w.click("Добавить");
    assert!(w.app.pause_question.is_some());
    w.click("Отмена");
    assert!(w.app.pause_question.is_none());
    assert!(matches!(w.app.dialog, Some(Dialog::Exception(_))));
    assert_eq!(w.app.store.link.phase, Phase::Online);
    assert!(!w.app.store.pending(Purpose::Pause));
    w.click("Добавить");
    w.click("Сохранить и переподключиться");
    w.until(|a| a.dialog.is_none() && a.store.link.phase == Phase::Online && !a.store.loading());
    assert!(w.app.store.issue.is_none());
}

#[test]
fn clean_start_and_failed_session_have_distinct_actions() {
    let mut w = WindowTest::new("--empty");
    w.click("Create manually");
    assert!(matches!(w.app.dialog, Some(Dialog::Profile(_))));
    w.key(Key::Escape, Modifiers::NONE);
    w.app.store.offline(Issue::Offline);
    w.text("Core unavailable");
    w.click("Retry");
    w.until(|a| a.store.catalog_version > 0 && a.store.link.phase == Phase::Idle);
    assert!(w.app.store.profiles.is_empty());
    w.click("Add subscription");
    assert!(matches!(w.app.dialog, Some(Dialog::Group(_))));
    w.app.dismiss();
    w.app.close(&w.ctx);
    w.until(|a| a.exiting);
}

#[test]
fn hiding_dismisses_codes_and_masks_unsaved_credentials() {
    let mut w = WindowTest::new("--mock");
    w.app.new_profile();
    let Some(Dialog::Profile(form)) = &mut w.app.dialog else {
        panic!()
    };
    form.reveal = true;
    form.server = "test.example.org".into();
    w.app.hidden.set(true);
    w.frame(vec![]);
    let Some(Dialog::Profile(form)) = &w.app.dialog else {
        panic!()
    };
    assert!(!form.reveal);
    assert_eq!(form.server, "test.example.org");
    w.app
        .show(Dialog::OtpCode(credentials::Code::new(dto::OtpCode {
            code: dto::Secret("000000".into()),
            remaining: Some(30),
        })));
    w.frame(vec![]);
    assert!(w.app.dialog.is_none());
    assert!(!w.app.store.pending(Purpose::Stats));
}

#[test]
fn selecting_all_after_catalog_shrinks_does_not_reuse_indexes() {
    let mut w = WindowTest::new("--mock");
    w.app.go(Page::Profiles);
    w.frame(vec![]);
    assert!(w.app.catalog.index.rows.len() > 5);
    w.app.store.profiles = Default::default();
    w.key(Key::A, Modifiers::COMMAND);
    assert!(w.app.catalog.selection.is_empty());
}

#[test]
fn group_menu_uses_the_selected_id() {
    let mut w = WindowTest::new("--mock");
    w.app.go(Page::Profiles);
    let group_menu = w.text("All groups");
    w.click_at(group_menu);
    w.click("Baltic");
    assert_eq!(w.app.catalog.filter.group, Some(3));
    assert_eq!(w.app.catalog.index.rows.len(), 3);
    w.click_at(group_menu);
    w.click("All groups");
    assert_eq!(w.app.catalog.index.rows.len(), 12);
}

#[test]
fn automatic_choice_and_pinned_server_round_trip() {
    let mut w = WindowTest::new("--mock");
    let mut profile = crate::forms::ProfileForm::new(2, dto::Protocol::Autoselector);
    profile.name = "Automatic north".into();
    w.app.fetch(
        Op::SaveProfile {
            id: None,
            group_id: 1,
            profile: profile.build().unwrap(),
        },
        Purpose::SaveProfile,
    );
    w.until(|a| a.dialog.is_none() && a.store.profiles.len() == 13);
    let id = w
        .app
        .store
        .profiles
        .iter()
        .find(|p| p.protocol == "autoselector")
        .unwrap()
        .id;
    w.app.store.link.selected = Some(id);
    w.click("Server selection");
    w.until(|a| a.waiting.is_none());
    w.text("Helsinki");
    w.text("No reply");
    w.key(Key::Escape, Modifiers::NONE);
    w.click("Connect");
    w.until(|a| a.store.link.phase == Phase::Online);
    w.click("Server selection");
    w.until(|a| a.waiting.is_none());
    let pin_menu = w.text("Automatic");
    w.click_at(pin_menu);
    w.click("Stockholm");
    w.click("Apply");
    w.until(|a| a.waiting.is_none());
    assert!(w.app.dialog_issue.is_none());
    w.key(Key::Escape, Modifiers::NONE);
    w.click("Server selection");
    w.until(|a| a.waiting.is_none());
    w.text("38 ms   ·   Active");
    w.click("History");
    w.until(|a| a.waiting.is_none());
    w.text("Helsinki");
    w.click("Live");
    w.until(|a| a.waiting.is_none());
    w.frame(vec![]);
    w.frame(vec![]);
    w.click_at(pin_menu);
    w.click("Automatic");
    w.click("Apply");
    w.until(|a| a.waiting.is_none());
    w.text("26 ms   ·   Active");
}

#[test]
fn cancelled_quit_preserves_the_profile_editor() {
    let mut w = WindowTest::new("--mock");
    w.app.new_profile();
    let Some(Dialog::Profile(form)) = &mut w.app.dialog else {
        panic!()
    };
    form.name = "Pending server".into();
    w.app.close(&w.ctx);
    w.click("Cancel");
    assert!(!w.app.quit_requested);
    let Some(Dialog::Profile(form)) = &w.app.dialog else {
        panic!()
    };
    assert_eq!(form.name, "Pending server");
    w.app.close(&w.ctx);
    w.click("Quit");
    w.until(|a| a.exiting);
}

#[test]
fn exception_dialog_allows_selected_candidates_with_empty_input() {
    let mut w = WindowTest::new("--mock");
    w.app.exception(None, None);
    w.frame(vec![]);
    w.until(|a| !a.store.pending(Purpose::Coverage(1)));
    let Some(Dialog::Exception(form)) = &mut w.app.dialog else {
        panic!()
    };
    form.seed_candidate_only("cdn.example.net");
    w.frame(vec![]);
    let capture = dto::Capture {
        site: "example.org".into(),
        events: vec![dto::CaptureIssue {
            host: "media.example.net".into(),
            reason: dto::Reason::NetworkError,
        }],
        observed: vec![],
        blocked: 0,
    };
    w.app.capturing = Some("example.org".into());
    w.app.accept_capture(capture);
    w.frame(vec![]);
    w.click("Add");
    assert!(w.app.dialog_issue.is_none());
    w.until(|a| a.dialog.is_none() && !a.store.loading());
}
