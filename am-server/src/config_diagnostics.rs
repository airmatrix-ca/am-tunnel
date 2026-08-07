//! Rendering of TOML errors with their source spans.

use std::{ops::Range, path::Path};

use annotate_snippets::{AnnotationKind, Group, Level, Renderer, Snippet};
use toml_spanner::Error;

struct Diagnostic {
    message: String,
    span: Option<Range<usize>>,
    label: Option<String>,
    secondary: Option<(Range<usize>, String)>,
}

/// Renders all TOML errors as plain annotated source snippets.
pub fn render(source: &str, path: &Path, errors: &[Error]) -> String {
    let diagnostics: Vec<_> = errors
        .iter()
        .map(|error| from_toml_error(error, source))
        .collect();
    let groups: Vec<_> = diagnostics
        .iter()
        .map(|diagnostic| {
            let title = Level::ERROR.primary_title(&diagnostic.message);
            let Some(span) = diagnostic.span.clone() else {
                return Group::with_title(title);
            };
            let mut primary = AnnotationKind::Primary.span(span);
            if let Some(label) = &diagnostic.label {
                primary = primary.label(label);
            }
            let mut snippet = Snippet::source(source)
                .path(path.to_string_lossy())
                .annotation(primary);
            if let Some((span, label)) = &diagnostic.secondary {
                snippet = snippet
                    .annotation(AnnotationKind::Context.span(span.clone()).label(label));
            }
            title.element(snippet)
        })
        .collect();

    Renderer::plain().render(&groups).to_string()
}

fn from_toml_error(error: &Error, source: &str) -> Diagnostic {
    let mut diagnostic = Diagnostic {
        message: error.message_with_path(source),
        span: None,
        label: None,
        secondary: None,
    };
    if let Some((span, text)) = error.primary_label() {
        diagnostic.span = Some(span.range());
        if !text.is_empty() {
            diagnostic.label = Some(text);
        }
    }
    if let Some((span, text)) = error.secondary_label() {
        diagnostic.secondary = Some((span.range(), text));
    }
    diagnostic
}
