use std::collections::BTreeMap;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum WordPart {
    Literal(String),
    Var(String),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Word {
    pub parts: Vec<WordPart>,
}

impl Word {
    pub fn expand(&self, env: &BTreeMap<String, String>) -> String {
        let mut out = String::new();
        for part in &self.parts {
            match part {
                WordPart::Literal(s) => out.push_str(s),
                WordPart::Var(name) => {
                    if let Some(val) = env.get(name) {
                        out.push_str(val);
                    }
                }
            }
        }
        out
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Token {
    Word(Word),
    Pipe,
    AndIf,
    OrIf,
    Semi,
    RedirectOut,
    RedirectAppend,
    RedirectIn,
}

pub fn tokenize(input: &str) -> Result<Vec<Token>, String> {
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0_usize;
    let mut tokens = Vec::new();

    while i < chars.len() {
        let ch = chars[i];
        if ch.is_whitespace() {
            i += 1;
            continue;
        }
        if ch == '#' {
            break;
        }
        if ch == ';' {
            tokens.push(Token::Semi);
            i += 1;
            continue;
        }
        if ch == '|' {
            if i + 1 < chars.len() && chars[i + 1] == '|' {
                tokens.push(Token::OrIf);
                i += 2;
            } else {
                tokens.push(Token::Pipe);
                i += 1;
            }
            continue;
        }
        if ch == '&' {
            if i + 1 < chars.len() && chars[i + 1] == '&' {
                tokens.push(Token::AndIf);
                i += 2;
                continue;
            }
            return Err("unexpected '&' (background '&' not supported)".into());
        }
        if ch == '>' {
            if i + 1 < chars.len() && chars[i + 1] == '>' {
                tokens.push(Token::RedirectAppend);
                i += 2;
            } else {
                tokens.push(Token::RedirectOut);
                i += 1;
            }
            continue;
        }
        if ch == '<' {
            tokens.push(Token::RedirectIn);
            i += 1;
            continue;
        }

        let word = lex_word(&chars, &mut i)?;
        tokens.push(Token::Word(word));
    }
    Ok(tokens)
}

fn lex_word(chars: &[char], i: &mut usize) -> Result<Word, String> {
    let mut parts = Vec::new();
    let mut buf = String::new();

    while *i < chars.len() {
        let ch = chars[*i];
        if ch.is_whitespace() || matches!(ch, '|' | '&' | ';' | '>' | '<' | '#') {
            break;
        }
        match ch {
            '\'' => {
                *i += 1;
                while *i < chars.len() && chars[*i] != '\'' {
                    buf.push(chars[*i]);
                    *i += 1;
                }
                if *i >= chars.len() {
                    return Err("unterminated single quote".into());
                }
                *i += 1;
            }
            '"' => {
                *i += 1;
                while *i < chars.len() && chars[*i] != '"' {
                    let c = chars[*i];
                    if c == '\\' && *i + 1 < chars.len() {
                        let next = chars[*i + 1];
                        if matches!(next, '"' | '\\' | '$') {
                            buf.push(next);
                            *i += 2;
                            continue;
                        }
                    }
                    if c == '$' {
                        if !buf.is_empty() {
                            parts.push(WordPart::Literal(std::mem::take(&mut buf)));
                        }
                        *i += 1;
                        let name = lex_var_name(chars, i)?;
                        if name.is_empty() {
                            buf.push('$');
                        } else {
                            parts.push(WordPart::Var(name));
                        }
                        continue;
                    }
                    buf.push(c);
                    *i += 1;
                }
                if *i >= chars.len() {
                    return Err("unterminated double quote".into());
                }
                *i += 1;
            }
            '\\' => {
                *i += 1;
                if *i < chars.len() {
                    buf.push(chars[*i]);
                    *i += 1;
                } else {
                    buf.push('\\');
                }
            }
            '$' => {
                if !buf.is_empty() {
                    parts.push(WordPart::Literal(std::mem::take(&mut buf)));
                }
                *i += 1;
                let name = lex_var_name(chars, i)?;
                if name.is_empty() {
                    buf.push('$');
                } else {
                    parts.push(WordPart::Var(name));
                }
            }
            other => {
                buf.push(other);
                *i += 1;
            }
        }
    }
    if !buf.is_empty() || parts.is_empty() {
        parts.push(WordPart::Literal(buf));
    }
    Ok(Word { parts })
}

fn lex_var_name(chars: &[char], i: &mut usize) -> Result<String, String> {
    if *i < chars.len() && chars[*i] == '{' {
        *i += 1;
        let start = *i;
        while *i < chars.len() && chars[*i] != '}' {
            *i += 1;
        }
        if *i >= chars.len() {
            return Err("unterminated ${...}".into());
        }
        let name: String = chars[start..*i].iter().collect();
        *i += 1;
        return Ok(name);
    }
    let start = *i;
    while *i < chars.len() && (chars[*i].is_ascii_alphanumeric() || chars[*i] == '_') {
        *i += 1;
    }
    Ok(chars[start..*i].iter().collect())
}
