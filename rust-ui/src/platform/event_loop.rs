//! Win32 suppresses WM_PAINT for hidden windows. eframe 0.33 switches to
//! Poll after requesting a redraw and expects that event to return to Wait.
//! Deliver it directly at the end of a batch while our single window is in
//! the tray. Leave Wait and scheduled deadlines intact. No timer or polling
//! thread is needed to receive IPC replies, hotkeys or the tray's Show event.
use eframe::{EframeWinitApplication, UserEvent};
use std::{cell::Cell, rc::Rc};
use winit::{
    application::ApplicationHandler,
    event::{DeviceEvent, DeviceId, StartCause, WindowEvent},
    event_loop::{ActiveEventLoop, ControlFlow, EventLoop},
    window::WindowId,
};

pub(crate) fn run(
    options: eframe::NativeOptions,
    create: eframe::AppCreator<'_>,
    hidden: Rc<Cell<bool>>,
) -> eframe::Result {
    let events = EventLoop::<UserEvent>::with_user_event().build()?;
    let mut desktop = Desktop {
        app: eframe::create_native("ThroneNext", options, create, &events),
        window: None,
        hidden,
    };
    events.run_app(&mut desktop)?;
    Ok(())
}

struct Desktop<'a> {
    app: EframeWinitApplication<'a>,
    window: Option<WindowId>,
    hidden: Rc<Cell<bool>>,
}

impl ApplicationHandler<UserEvent> for Desktop<'_> {
    fn about_to_wait(&mut self, events: &ActiveEventLoop) {
        if self.hidden.get()
            && events.control_flow() == ControlFlow::Poll
            && !events.exiting()
            && let Some(id) = self.window
        {
            self.app
                .window_event(events, id, WindowEvent::RedrawRequested);
        }
        self.app.about_to_wait(events);
    }

    fn window_event(&mut self, events: &ActiveEventLoop, id: WindowId, event: WindowEvent) {
        self.window.get_or_insert(id);
        self.app.window_event(events, id, event);
    }
    fn new_events(&mut self, events: &ActiveEventLoop, cause: StartCause) {
        self.app.new_events(events, cause);
    }
    fn user_event(&mut self, events: &ActiveEventLoop, event: UserEvent) {
        self.app.user_event(events, event);
    }
    fn device_event(&mut self, events: &ActiveEventLoop, id: DeviceId, event: DeviceEvent) {
        self.app.device_event(events, id, event);
    }
    fn resumed(&mut self, events: &ActiveEventLoop) {
        self.app.resumed(events);
    }
    fn suspended(&mut self, events: &ActiveEventLoop) {
        self.app.suspended(events);
    }
    fn memory_warning(&mut self, events: &ActiveEventLoop) {
        self.app.memory_warning(events);
    }
    fn exiting(&mut self, events: &ActiveEventLoop) {
        self.app.exiting(events);
    }
}
