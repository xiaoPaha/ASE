//! 排除规则与扩展名过滤。
//!
//! 语义对齐 `specs/CLI_SPEC.md` §3.1（globset 风格）：
//! - 含 `/` 的模式匹配完整相对路径；不含 `/` 的模式匹配任意深度的**文件名**；
//! - `*` 匹配任意长度但**不跨越 `/`**；`?` 匹配单个非 `/` 字符；
//! - `**` 可跨越 `/`；
//! - 支持字符类 `[abc]`、`[a-z]`、`[!abc]`；
//! - 支持花括号展开 `{a,b}`（不嵌套）。
//!
//! 安全无关：排除规则只影响"哪些文件被发现"，不改变任何路径安全判定。

use crate::safety::path::to_slash_path;
use std::collections::HashMap;
use std::path::Path;

/// 默认排除目录（CLI_SPEC §3.2）。
///
/// **不得**包含 `.env` 或其它凭证文件——它们正是需要扫描的对象。
pub const DEFAULT_EXCLUDES: &[&str] = &[
    ".git",
    ".hg",
    ".svn",
    "target",
    "node_modules",
    ".venv",
    "venv",
    "dist",
    "build",
    ".next",
    "vendor",
];

/// 一条已编译的排除模式。
#[derive(Debug, Clone)]
struct CompiledPattern {
    tokens: Vec<Token>,
    matches_path: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    Literal(char),
    AnyNoSeparator,
    Star,
    DoubleStar,
    /// `**/`：匹配零个或多个目录前缀（可跨 `/`，且允许零层）。
    DoubleStarDir,
    Class {
        negated: bool,
        ranges: Vec<(char, char)>,
    },
}

/// 排除规则集合。
#[derive(Debug, Clone, Default)]
pub struct ExcludeSet {
    patterns: Vec<CompiledPattern>,
    raw: Vec<String>,
}

impl ExcludeSet {
    /// 构造：`include_defaults` 为真时叠加默认列表，`user` 为用户模式（追加，不替换）。
    ///
    /// 无法解析的模式（如未闭合的字符类）会被忽略（排除规则只影响发现范围，
    /// 不影响安全边界；非法模式在 CLI 层由 `--exclude` 校验负责报错）。
    pub fn new(include_defaults: bool, user: &[String]) -> Self {
        let mut patterns = Vec::new();
        let mut raw = Vec::new();
        if include_defaults {
            for item in DEFAULT_EXCLUDES {
                patterns.extend(compile(item));
                raw.push((*item).to_string());
            }
        }
        for item in user {
            patterns.extend(compile(item));
            raw.push(item.clone());
        }
        Self { patterns, raw }
    }

    /// 实际生效的原始模式（用于终端输出）。
    pub fn patterns(&self) -> &[String] {
        &self.raw
    }

    /// 空集合（不排除任何内容）。
    pub fn empty() -> Self {
        Self::default()
    }

    /// 规则数量。
    pub fn len(&self) -> usize {
        self.patterns.len()
    }

    /// 是否没有任何规则。
    pub fn is_empty(&self) -> bool {
        self.patterns.is_empty()
    }

    /// 判断相对路径是否被排除。
    pub fn is_excluded(&self, relative: &Path) -> bool {
        if self.patterns.is_empty() {
            return false;
        }
        let slash_path = to_slash_path(relative);
        let file_name = relative
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default();
        let path_chars: Vec<char> = slash_path.chars().collect();
        let name_chars: Vec<char> = file_name.chars().collect();

        self.patterns.iter().any(|pattern| {
            let target = if pattern.matches_path {
                &path_chars
            } else {
                &name_chars
            };
            matches_tokens(&pattern.tokens, target)
        })
    }
}

/// 编译一个模式（先展开花括号）。
fn compile(raw: &str) -> Vec<CompiledPattern> {
    let matches_path = raw.contains('/') || raw.contains('\\');
    let normalized = raw.replace('\\', "/");
    expand_braces(&normalized)
        .into_iter()
        .filter_map(|pattern| {
            parse_tokens(&pattern).map(|tokens| CompiledPattern {
                tokens,
                matches_path,
            })
        })
        .collect()
}

/// 展开 `{a,b}`（最多 64 个结果，不嵌套）。
fn expand_braces(pattern: &str) -> Vec<String> {
    let Some(open) = pattern.find('{') else {
        return vec![pattern.to_string()];
    };
    let Some(close_rel) = pattern[open..].find('}') else {
        return vec![pattern.to_string()];
    };
    let close = open + close_rel;
    let body = &pattern[open + 1..close];
    if body.is_empty() {
        return vec![pattern.to_string()];
    }
    let alternatives: Vec<&str> = body.split(',').collect();
    let mut expanded = Vec::new();
    for alternative in alternatives {
        let candidate = format!(
            "{}{}{}",
            &pattern[..open],
            alternative,
            &pattern[close + 1..]
        );
        expanded.extend(expand_braces(&candidate));
        if expanded.len() > 64 {
            break;
        }
    }
    expanded
}

/// 解析为 token 序列；未闭合的字符类返回 `None`。
fn parse_tokens(pattern: &str) -> Option<Vec<Token>> {
    let chars: Vec<char> = pattern.chars().collect();
    let mut tokens = Vec::new();
    let mut index = 0;
    while index < chars.len() {
        match chars[index] {
            '*' => {
                if chars.get(index + 1) == Some(&'*') {
                    if chars.get(index + 2) == Some(&'/') {
                        tokens.push(Token::DoubleStarDir);
                        index += 3;
                    } else {
                        tokens.push(Token::DoubleStar);
                        index += 2;
                    }
                } else {
                    tokens.push(Token::Star);
                    index += 1;
                }
            }
            '?' => {
                tokens.push(Token::AnyNoSeparator);
                index += 1;
            }
            '[' => {
                let mut cursor = index + 1;
                let negated = matches!(chars.get(cursor), Some('!') | Some('^'));
                if negated {
                    cursor += 1;
                }
                let mut ranges = Vec::new();
                let mut closed = false;
                while cursor < chars.len() {
                    if chars[cursor] == ']' {
                        closed = true;
                        cursor += 1;
                        break;
                    }
                    let start = chars[cursor];
                    if chars.get(cursor + 1) == Some(&'-')
                        && chars.get(cursor + 2).is_some()
                        && chars[cursor + 2] != ']'
                    {
                        ranges.push((start, chars[cursor + 2]));
                        cursor += 3;
                    } else {
                        ranges.push((start, start));
                        cursor += 1;
                    }
                }
                if !closed {
                    return None;
                }
                tokens.push(Token::Class { negated, ranges });
                index = cursor;
            }
            character => {
                tokens.push(Token::Literal(character));
                index += 1;
            }
        }
    }
    Some(tokens)
}

/// Token 序列与文本匹配（带记忆化，避免指数回溯）。
fn matches_tokens(tokens: &[Token], text: &[char]) -> bool {
    let mut memo: HashMap<(usize, usize), bool> = HashMap::new();
    fn go(
        ti: usize,
        si: usize,
        tokens: &[Token],
        text: &[char],
        memo: &mut HashMap<(usize, usize), bool>,
    ) -> bool {
        if let Some(cached) = memo.get(&(ti, si)) {
            return *cached;
        }
        let result = match tokens.get(ti) {
            None => si == text.len(),
            Some(Token::Literal(expected)) => {
                text.get(si) == Some(expected) && go(ti + 1, si + 1, tokens, text, memo)
            }
            Some(Token::AnyNoSeparator) => match text.get(si) {
                Some(character) if *character != '/' => go(ti + 1, si + 1, tokens, text, memo),
                _ => false,
            },
            Some(Token::Star) => {
                go(ti + 1, si, tokens, text, memo)
                    || matches!(
                        text.get(si),
                        Some(character) if *character != '/'
                    ) && go(ti, si + 1, tokens, text, memo)
            }
            Some(Token::DoubleStar) => {
                go(ti + 1, si, tokens, text, memo)
                    || (si < text.len() && go(ti, si + 1, tokens, text, memo))
            }
            Some(Token::DoubleStarDir) => {
                // 零层目录，或吞掉下一个完整目录前缀（到下一个 `/`）。
                if go(ti + 1, si, tokens, text, memo) {
                    true
                } else {
                    match text[si..].iter().position(|character| *character == '/') {
                        // 停留在同一个 `**/` token 上，继续吞掉下一层目录。
                        Some(offset) => go(ti, si + offset + 1, tokens, text, memo),
                        None => false,
                    }
                }
            }
            Some(Token::Class { negated, ranges }) => match text.get(si) {
                Some(character) if *character != '/' => {
                    let hit = ranges
                        .iter()
                        .any(|(start, end)| character >= start && character <= end);
                    (hit != *negated) && go(ti + 1, si + 1, tokens, text, memo)
                }
                _ => false,
            },
        };
        memo.insert((ti, si), result);
        result
    }
    go(0, 0, tokens, text, &mut memo)
}

/// 扩展名过滤：`None` 表示不过滤。
pub fn extension_allowed(filter: &Option<Vec<String>>, path: &Path) -> bool {
    let Some(allowed) = filter else {
        return true;
    };
    if allowed.is_empty() {
        return true;
    }
    let Some(extension) = path.extension().and_then(|value| value.to_str()) else {
        return false;
    };
    let extension = extension.to_lowercase();
    allowed
        .iter()
        .any(|item| item.trim_start_matches('.').to_lowercase() == extension)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn default_list_does_not_exclude_env_files() {
        let set = ExcludeSet::new(true, &[]);
        assert!(!set.is_excluded(&PathBuf::from(".env")));
        assert!(!set.is_excluded(&PathBuf::from("configs/.env")));
        assert!(set.is_excluded(&PathBuf::from("target")));
        assert!(set.is_excluded(&PathBuf::from("a/target")));
    }

    #[test]
    fn user_patterns_are_additive() {
        let set = ExcludeSet::new(true, &["*.log".to_string()]);
        assert!(set.is_excluded(&PathBuf::from("logs/app.log")));
        assert!(set.is_excluded(&PathBuf::from("target")));
    }

    #[test]
    fn no_default_excludes_keeps_only_user_patterns() {
        let set = ExcludeSet::new(false, &[]);
        assert!(!set.is_excluded(&PathBuf::from("target")));
        assert!(set.is_empty());

        let set = ExcludeSet::new(false, &["secret/**".to_string()]);
        assert!(set.is_excluded(&PathBuf::from("secret/a.txt")));
    }

    #[test]
    fn slash_patterns_match_relative_paths() {
        let set = ExcludeSet::new(false, &["configs/internal/*.json".to_string()]);
        assert!(set.is_excluded(&PathBuf::from("configs/internal/a.json")));
        assert!(!set.is_excluded(&PathBuf::from("other/configs/internal/a.json")));
    }

    #[test]
    fn star_does_not_cross_separator_but_double_star_does() {
        let set = ExcludeSet::new(false, &["configs/*.json".to_string()]);
        assert!(set.is_excluded(&PathBuf::from("configs/a.json")));
        assert!(!set.is_excluded(&PathBuf::from("configs/sub/a.json")));

        let set = ExcludeSet::new(false, &["configs/**/*.json".to_string()]);
        assert!(set.is_excluded(&PathBuf::from("configs/a.json")));
        assert!(set.is_excluded(&PathBuf::from("configs/sub/a.json")));
        assert!(set.is_excluded(&PathBuf::from("configs/a/b/c.json")));
    }

    #[test]
    fn character_classes_and_braces_are_supported() {
        let set = ExcludeSet::new(false, &["[ab].txt".to_string()]);
        assert!(set.is_excluded(&PathBuf::from("a.txt")));
        assert!(set.is_excluded(&PathBuf::from("b.txt")));
        assert!(!set.is_excluded(&PathBuf::from("c.txt")));

        let set = ExcludeSet::new(false, &["{a,b}.log".to_string()]);
        assert!(set.is_excluded(&PathBuf::from("a.log")));
        assert!(set.is_excluded(&PathBuf::from("b.log")));
        assert!(!set.is_excluded(&PathBuf::from("c.log")));

        let set = ExcludeSet::new(false, &["[!a]*.tmp".to_string()]);
        assert!(set.is_excluded(&PathBuf::from("build.tmp")));
        assert!(!set.is_excluded(&PathBuf::from("abuild.tmp")));
    }

    #[test]
    fn extension_filter_is_case_insensitive() {
        let filter = Some(vec!["json".to_string(), ".TOML".to_string()]);
        assert!(extension_allowed(&filter, Path::new("a.JSON")));
        assert!(extension_allowed(&filter, Path::new("b.toml")));
        assert!(!extension_allowed(&filter, Path::new("c.md")));
        assert!(!extension_allowed(&filter, Path::new("noext")));
        assert!(extension_allowed(&None, Path::new("c.md")));
    }
}
