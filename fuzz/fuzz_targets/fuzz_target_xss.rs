#![no_main]

use libfuzzer_sys::fuzz_target;
use std::fmt::Write as _;
use uu_git_server::web::gui::templates::{
    DashboardTemplate, ErrorTemplate, LoginTemplate, RegisterTemplate, RenderOr500, RepoEntry,
    SettingsTemplate,
};

const PREFIX: &str = "XSS_START_";
const SUFFIX: &str = "_XSS_END";

/// Точная копия того, как Askama экранирует HTML-спецсимволы.
fn askama_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        if matches!(ch, '"' | '&' | '\'' | '<' | '>') {
            // Запись в String не может завершиться ошибкой.
            let _ = write!(out, "&#{};", ch as u32);
        } else {
            out.push(ch);
        }
    }
    out
}

fn has_html_special(input: &str) -> bool {
    input
        .chars()
        .any(|ch| matches!(ch, '"' | '&' | '\'' | '<' | '>'))
}

/// Проверяет, что значение с маркерами отрисовано ровно в экранированном виде
/// и (если в нём есть HTML-спецсимволы) нигде не попало в HTML сырым.
fn assert_escaped(rendered: &str, raw: &str, escaped: &str, context: &str) {
    assert!(
        rendered.contains(escaped),
        "escaped value missing in {context}: expected {escaped:?}"
    );
    if has_html_special(raw) {
        assert!(
            !rendered.contains(raw),
            "unescaped value in {context}: {raw:?}"
        );
    }
}

fuzz_target!(|data: &[u8]| {
    let Ok(input) = std::str::from_utf8(data) else {
        return;
    };
    // Ограничиваем размер, чтобы шаблоны не рендерили мегабайтные строки.
    if input.len() > 4096 {
        return;
    }

    let raw = format!("{PREFIX}{input}{SUFFIX}");
    let escaped = format!("{PREFIX}{}{SUFFIX}", askama_escape(input));

    // Отражённая XSS: текст ошибки в формах входа/регистрации.
    let login = LoginTemplate {
        error: Some(raw.clone()),
    }
    .render_or_500();
    assert_escaped(&login, &raw, &escaped, "login reflected error");

    let register = RegisterTemplate {
        error: Some(raw.clone()),
    }
    .render_or_500();
    assert_escaped(&register, &raw, &escaped, "register reflected error");

    let error = ErrorTemplate {
        title: raw.clone(),
        message: raw.clone(),
    }
    .render_or_500();
    assert_escaped(&error, &raw, &escaped, "error page");

    // Отражённая XSS в дашборде (ошибка создания репозитория и т.п.).
    let dashboard_error = DashboardTemplate {
        user: None,
        avatar_initial: "?".to_string(),
        repos: Vec::new(),
        languages: Vec::new(),
        error: Some(raw.clone()),
    }
    .render_or_500();
    assert_escaped(
        &dashboard_error,
        &raw,
        &escaped,
        "dashboard reflected error",
    );

    // Хранимая XSS: имя пользователя/владельца и поля репозиториев из БД/ФС.
    let entry = RepoEntry {
        path: raw.clone(),
        http_url: raw.clone(),
        ssh_url: raw.clone(),
        is_private: false,
        is_owner: true,
        languages: vec![raw.clone()],
        languages_csv: raw.clone(),
        updated_label: raw.clone(),
        updated_ts: 0,
    };
    let dashboard_stored = DashboardTemplate {
        user: Some(raw.clone()),
        avatar_initial: raw.clone(),
        repos: vec![entry.clone(), entry],
        languages: vec![raw.clone()],
        error: None,
    }
    .render_or_500();

    // Имя в навигации и сайдбаре, аватар, списки языков.
    assert_escaped(&dashboard_stored, &raw, &escaped, "dashboard stored user");
    // Поля репозиториев (path, http_url, ssh_url, languages, updated_label и data-атрибуты).
    assert_escaped(
        &dashboard_stored,
        &raw,
        &escaped,
        "dashboard stored repos",
    );

    // Страница настроек: имя, владелец, репозиторий, ветка, коллабораторы,
    // clone-URL и flash-сообщение.
    let settings = SettingsTemplate {
        user: raw.clone(),
        avatar_initial: raw.clone(),
        owner: raw.clone(),
        repo: raw.clone(),
        is_private: false,
        default_branch: Some(raw.clone()),
        collaborators: vec![raw.clone()],
        http_url: raw.clone(),
        ssh_url: raw.clone(),
        message: Some(raw.clone()),
    }
    .render_or_500();
    assert_escaped(&settings, &raw, &escaped, "settings page");
});
