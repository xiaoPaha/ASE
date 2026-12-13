//! 报告输出层。
//!
//! TASK-001 只实现 JSON 渲染；终端摘要渲染属 TASK-005。

pub mod html;
pub mod json;
pub mod text;

pub use html::render as render_html;
pub use json::render as render_json;
pub use text::render as render_text;
