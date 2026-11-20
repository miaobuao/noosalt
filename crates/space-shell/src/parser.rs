use crate::lexer::{Token, Word};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Connector {
    Seq,
    And,
    Or,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RedirectOut {
    pub append: bool,
    pub target: Word,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SimpleCommand {
    pub args: Vec<Word>,
    pub stdin_file: Option<Word>,
    pub stdout_redirect: Option<RedirectOut>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Pipeline {
    pub commands: Vec<SimpleCommand>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Program {
    pub first: Pipeline,
    pub rest: Vec<(Connector, Pipeline)>,
}

pub fn parse(tokens: &[Token]) -> Result<Option<Program>, String> {
    if tokens.is_empty() {
        return Ok(None);
    }
    let mut pos = 0_usize;
    let first = parse_pipeline(tokens, &mut pos)?;
    let mut rest = Vec::new();
    while pos < tokens.len() {
        let conn = match &tokens[pos] {
            Token::Semi => Connector::Seq,
            Token::AndIf => Connector::And,
            Token::OrIf => Connector::Or,
            _ => return Err("unexpected token between commands".into()),
        };
        pos += 1;
        if pos >= tokens.len() && conn == Connector::Seq {
            break;
        }
        if pos >= tokens.len() {
            return Err("trailing logical operator".into());
        }
        let next = parse_pipeline(tokens, &mut pos)?;
        rest.push((conn, next));
    }
    Ok(Some(Program { first, rest }))
}

fn parse_pipeline(tokens: &[Token], pos: &mut usize) -> Result<Pipeline, String> {
    let mut commands = Vec::new();
    loop {
        commands.push(parse_simple_command(tokens, pos)?);
        if *pos < tokens.len() && tokens[*pos] == Token::Pipe {
            *pos += 1;
            continue;
        }
        break;
    }
    Ok(Pipeline { commands })
}

fn parse_simple_command(tokens: &[Token], pos: &mut usize) -> Result<SimpleCommand, String> {
    let mut args = Vec::new();
    let mut stdin_file = None;
    let mut stdout_redirect = None;

    while *pos < tokens.len() {
        match &tokens[*pos] {
            Token::Word(w) => {
                args.push(w.clone());
                *pos += 1;
            }
            Token::RedirectIn => {
                *pos += 1;
                let Some(Token::Word(w)) = tokens.get(*pos) else {
                    return Err("expected path after '<'".into());
                };
                stdin_file = Some(w.clone());
                *pos += 1;
            }
            Token::RedirectOut => {
                *pos += 1;
                let Some(Token::Word(w)) = tokens.get(*pos) else {
                    return Err("expected path after '>'".into());
                };
                stdout_redirect = Some(RedirectOut {
                    append: false,
                    target: w.clone(),
                });
                *pos += 1;
            }
            Token::RedirectAppend => {
                *pos += 1;
                let Some(Token::Word(w)) = tokens.get(*pos) else {
                    return Err("expected path after '>>'".into());
                };
                stdout_redirect = Some(RedirectOut {
                    append: true,
                    target: w.clone(),
                });
                *pos += 1;
            }
            Token::Pipe | Token::AndIf | Token::OrIf | Token::Semi => break,
        }
    }
    if args.is_empty() {
        return Err("empty command".into());
    }
    Ok(SimpleCommand {
        args,
        stdin_file,
        stdout_redirect,
    })
}
