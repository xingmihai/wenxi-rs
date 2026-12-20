//! Parser-rule engine ported from `lib/data/parser_rules/`:
//!
//! * `rule` — `ParserRule` model, schema/result validation, v3 expression
//! * `expression` — portable workflow expression evaluator (v4)
//! * `codecs` — request body codecs and response decoders
//! * `workflow` — v4 workflow schema and execution engine
//! * `engine` — v3/v4 dispatch engine
//! * `site_protection` — Cloudflare block/challenge detection
//! * `password_web_flow` / `password_document` — signed WebView password recipe
//! * `hub` / `server` — remote rule bundle verification, site lookup, password
//!   sharing and the hub job protocol
//! * `http` — `JsonHttp` transport adapter (`RuleTransport`)
//! * `crypto` / `bigint` — self-contained primitives used by expressions

pub mod bigint;
pub mod codecs;
pub mod crypto;
pub mod engine;
pub mod error;
pub mod expression;
pub mod http;
pub mod hub;
pub mod password_document;
pub mod password_web_flow;
pub mod rule;
pub mod server;
pub mod site_protection;
pub mod workflow;

pub use codecs::ParserRuleCodecs;
pub use engine::ParserRuleEngine;
pub use error::{ParserRuleError, RuleResult};
pub use expression::WorkflowExpression;
pub use http::{NativeParserRuleHttp, ParserRuleHttp, RuleTransport};
pub use hub::{
    ParserBundle, ParserHubOptions, ParserPasswordPrompt, ParserPasswordRequired,
    ParserRuleHub, ParserSharedPassword, ParserSite,
};
pub use password_document::ParserPasswordDocument;
pub use password_web_flow::{ParserPasswordWebFlow, ParserPasswordWebResult, PasswordWebRunner};
pub use rule::{ParserRule, RuleExpression};
pub use server::{ParserHubTransport, ParserServerClient};
pub use site_protection::ParserSiteProtection;
pub use workflow::{WorkflowEngine, WorkflowSchema};
