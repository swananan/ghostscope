use super::AppState;
use crossterm::event::{KeyCode, KeyEvent, KeyEventKind, KeyModifiers};

impl AppState {
    pub(crate) fn handle_debuginfod_consent_key(&mut self, key: KeyEvent) {
        if key.kind != KeyEventKind::Press {
            return;
        }
        if key.code == KeyCode::Char('c') && key.modifiers.contains(KeyModifiers::CONTROL) {
            self.debuginfod_consent.take();
            self.should_quit = true;
            return;
        }
        if key
            .modifiers
            .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT)
        {
            return;
        }
        let allow = match key.code {
            KeyCode::Char('y' | 'Y') => true,
            KeyCode::Char('n' | 'N') | KeyCode::Enter | KeyCode::Esc => false,
            _ => return,
        };
        if let Some(prompt) = self.debuginfod_consent.take() {
            let _ = prompt.decision.send(Some(allow));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        events::{DebuginfodConsent, EventRegistry},
        model::ui_state::LayoutMode,
    };

    #[test]
    fn consent_requires_explicit_yes_and_cancellation_does_not_accept() {
        for (key, expected) in [
            (KeyCode::Char('y'), Some(true)),
            (KeyCode::Char('n'), Some(false)),
            (KeyCode::Enter, Some(false)),
            (KeyCode::Esc, Some(false)),
            (KeyCode::Char('x'), None),
        ] {
            let (registry, _) = EventRegistry::new();
            let mut state = AppState::new(registry, LayoutMode::Horizontal);
            let (decision, receiver) = tokio::sync::watch::channel(None);
            state.debuginfod_consent = Some(DebuginfodConsent {
                urls: vec!["https://example.test".into()],
                decision,
            });
            state.handle_debuginfod_consent_key(KeyEvent::new(key, KeyModifiers::NONE));
            assert_eq!(*receiver.borrow(), expected);
            assert_eq!(state.debuginfod_consent.is_some(), expected.is_none());
        }
    }
}
