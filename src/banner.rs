use std::io::IsTerminal as _;

const COPPER: &str = "\x1b[38;2;224;75;37m";
const BRIGHT: &str = "\x1b[38;2;244;243;240m";
const MUTED: &str = "\x1b[38;2;146;146;150m";
const EMERALD: &str = "\x1b[38;2;52;211;153m";
const AMBER: &str = "\x1b[38;2;251;191;36m";
const ROSE: &str = "\x1b[38;2;251;113;133m";
const RESET: &str = "\x1b[0m";

#[derive(Clone, Copy, Debug)]
pub struct Style {
    pub color_enabled: bool,
}

impl Style {
    pub fn detect(disable_color: bool) -> Self {
        let env_disabled = std::env::var_os("NO_COLOR").is_some()
            || std::env::var("TERM").is_ok_and(|term| term == "dumb");
        let is_tty = std::io::stdout().is_terminal();
        Self {
            color_enabled: !disable_color && !env_disabled && is_tty,
        }
    }

    pub fn plain() -> Self {
        Self {
            color_enabled: false,
        }
    }

    pub fn copper(&self, text: &str) -> String {
        if self.color_enabled {
            format!("{COPPER}{text}{RESET}")
        } else {
            text.to_string()
        }
    }

    pub fn bright(&self, text: &str) -> String {
        if self.color_enabled {
            format!("{BRIGHT}{text}{RESET}")
        } else {
            text.to_string()
        }
    }

    pub fn muted(&self, text: &str) -> String {
        if self.color_enabled {
            format!("{MUTED}{text}{RESET}")
        } else {
            text.to_string()
        }
    }

    pub fn ok(&self, text: &str) -> String {
        if self.color_enabled {
            format!("{EMERALD}{text}{RESET}")
        } else {
            text.to_string()
        }
    }

    pub fn warn(&self, text: &str) -> String {
        if self.color_enabled {
            format!("{AMBER}{text}{RESET}")
        } else {
            text.to_string()
        }
    }

    pub fn danger(&self, text: &str) -> String {
        if self.color_enabled {
            format!("{ROSE}{text}{RESET}")
        } else {
            text.to_string()
        }
    }

    pub fn render_banner(&self, version: &str) -> String {
        let mark_top = "   ▄▀█ █ █ █▀▀ █ █ █▀ ▀█▀";
        let mark_bot = "   █▀█ █▄█ █▄█ █▄█ ▄█  █ ";
        let horizon = "   ──────────────────────";
        format!(
            "\n{}  {}\n{}  {}\n{}  {}\n",
            self.bright(mark_top),
            self.copper(&format!("cyber · v{version}")),
            self.bright(mark_bot),
            self.muted("offense · fix · retest"),
            self.copper(horizon),
            self.muted("august.so"),
        )
    }
}
