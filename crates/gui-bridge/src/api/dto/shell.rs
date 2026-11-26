use space_os::runtime_services::model;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ShellExecDto {
    pub stdout: String,
    pub stderr: String,
    pub exit_code: i32,
    pub cwd: String,
}

impl From<model::ShellExecInfo> for ShellExecDto {
    fn from(v: model::ShellExecInfo) -> Self {
        Self {
            stdout: v.stdout,
            stderr: v.stderr,
            exit_code: v.exit_code,
            cwd: v.cwd,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ShellPtyStatusDto {
    Idle,
    Exited,
}

fn split_pty_status(status: model::ShellPtyStatusInfo) -> (ShellPtyStatusDto, Option<i32>) {
    match status {
        model::ShellPtyStatusInfo::Idle => (ShellPtyStatusDto::Idle, None),
        model::ShellPtyStatusInfo::Exited { exit_code } => {
            (ShellPtyStatusDto::Exited, Some(exit_code))
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ShellPtyOpenDto {
    pub pty_id: u64,
    pub status: ShellPtyStatusDto,
    pub exit_code: Option<i32>,
    pub output: Vec<u8>,
}

impl From<model::ShellPtyOpenInfo> for ShellPtyOpenDto {
    fn from(v: model::ShellPtyOpenInfo) -> Self {
        let (status, exit_code) = split_pty_status(v.status);
        Self {
            pty_id: v.pty_id,
            status,
            exit_code,
            output: v.output,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ShellPtyPollDto {
    pub status: ShellPtyStatusDto,
    pub exit_code: Option<i32>,
    pub output: Vec<u8>,
}

impl From<model::ShellPtyPollInfo> for ShellPtyPollDto {
    fn from(v: model::ShellPtyPollInfo) -> Self {
        let (status, exit_code) = split_pty_status(v.status);
        Self {
            status,
            exit_code,
            output: v.output,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ShellCommandRecordDto {
    pub command: String,
    pub output: String,
    pub output_truncated: bool,
    pub exit_code: i32,
}

impl From<model::ShellCommandRecordInfo> for ShellCommandRecordDto {
    fn from(v: model::ShellCommandRecordInfo) -> Self {
        Self {
            command: v.command,
            output: v.output,
            output_truncated: v.output_truncated,
            exit_code: v.exit_code,
        }
    }
}
