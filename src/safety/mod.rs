//! 输出安全：终端控制字符转义。
//!
//! 契约来源：`specs/PATH_AND_FILE_SAFETY.md` §10 与 `specs/CLI_SPEC.md` §5.3。
//!
//! 所有进入终端的动态内容（文件名、字段值、证据、错误消息）都必须先经过
//! [`escape_terminal`]，防止 ANSI / OSC 控制序列注入（含 OSC 52 剪贴板写入）。

pub mod guard;
pub mod path;
pub(crate) mod sha256;
pub mod win;

/// 转义终端控制字符。
///
/// - 保留换行 `\n` 与制表符 `\t`；
/// - 其余控制字符（C0、C1、DEL）替换为可见的 `\u{XXXX}` 形式；
/// - 普通字符原样保留。
pub fn escape_terminal(input: &str) -> String {
    let mut escaped = String::with_capacity(input.len());
    for character in input.chars() {
        match character {
            '\n' | '\t' => escaped.push(character),
            c if c.is_control() => {
                escaped.push_str(&format!("\\u{{{:04x}}}", c as u32));
            }
            c => escaped.push(c),
        }
    }
    escaped
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_escape_sequences() {
        assert_eq!(escape_terminal("\u{1b}[31mred"), "\\u{001b}[31mred");
        assert_eq!(
            escape_terminal("\u{1b}]52;c;ZGF0YQ==\u{7}"),
            "\\u{001b}]52;c;ZGF0YQ==\\u{0007}"
        );
        assert_eq!(
            escape_terminal("carriage\rreturn"),
            "carriage\\u{000d}return"
        );
        assert_eq!(escape_terminal("del\u{7f}"), "del\\u{007f}");
    }

    #[test]
    fn keeps_plain_text_newline_and_tab() {
        assert_eq!(escape_terminal("a\tb\nc"), "a\tb\nc");
        assert_eq!(escape_terminal("普通路径/子目录"), "普通路径/子目录");
    }
}
