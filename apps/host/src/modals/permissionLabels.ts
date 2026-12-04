import type { PermissionTargetInput } from "../transport/types.ts";

export function resolveLocalizedAppName(
  name: Record<string, string> | null | undefined,
  locale: "en" | "zh",
  fallback: string,
): string {
  if (!name) return fallback;
  const preferred =
    locale === "zh"
      ? [name.zh, name["zh-CN"], name.zh_CN, name.en]
      : [name.en, name["en-US"], name.en_US, name.zh];
  for (const candidate of preferred) {
    if (typeof candidate === "string" && candidate.trim().length > 0) {
      return candidate.trim();
    }
  }
  const first = Object.values(name).find((v) => typeof v === "string" && v.trim().length > 0);
  return first?.trim() || fallback;
}

const HIGH_RISK_EXACT_CAPS = new Set([
  "io:shell",
  "io:media:microphone",
  "io:http:*",
  "srv:connect:*",
  "srv:connect:kernel.wm@1",
  "srv:connect:kernel.domains.governance@1",
  "srv:connect:kernel.pkg.manage@1",
  "srv:connect:kernel.host.prefs.write@1",
  "srv:connect:kernel.host.storage@1",
  "srv:connect:kernel.host.assets.write@1",
  "srv:connect:kernel.permissions.manage@1",
  "srv:connect:kernel.portal.security.account@1",
  "srv:connect:kernel.portal.security.space@1",
  "fs:mount:ro:/",
  "fs:mount:rw:/",
]);

export function isHighRiskCapability(cap: string): boolean {
  if (HIGH_RISK_EXACT_CAPS.has(cap)) return true;
  if (cap === "srv:connect:*" || cap.startsWith("srv:connect:*")) return true;
  return false;
}

export function describeCapability(
  cap: string,
  locale: "en" | "zh",
): { label: string; highRisk: boolean } {
  const zh = locale === "zh";
  const highRisk = isHighRiskCapability(cap);

  if (cap.startsWith("io:http:")) {
    const host = cap.slice("io:http:".length);
    return {
      highRisk: host === "*",
      label:
        host === "*"
          ? zh
            ? "访问任意外部网络地址"
            : "Access any external network host"
          : zh
            ? `访问网络地址 ${host}`
            : `Access network host ${host}`,
    };
  }

  if (cap.startsWith("fs:mount:rw:") || cap.startsWith("fs:mount:ro:")) {
    const rw = cap.startsWith("fs:mount:rw:");
    const path = cap.replace(/^fs:mount:(?:ro|rw):/, "") || "/";
    if (path === "/") {
      return {
        highRisk: true,
        label: rw
          ? zh
            ? "读写空间全部文件"
            : "Read and write all Space files"
          : zh
            ? "只读查看空间全部文件"
            : "Read all Space files",
      };
    }
    if (path === "/data") {
      return {
        highRisk: false,
        label: rw
          ? zh
            ? "读写空间数据目录"
            : "Read and write Space data"
          : zh
            ? "只读访问空间数据目录"
            : "Read Space data",
      };
    }
    if (path === "/.meta/space") {
      return {
        highRisk: rw,
        label: rw
          ? zh
            ? "读写空间基本信息"
            : "Read and update Space info"
          : zh
            ? "读取空间名称与基本信息"
            : "Read Space name and info",
      };
    }
    if (path === "/.meta/members") {
      return {
        highRisk: false,
        label: rw
          ? zh
            ? "查看并更新空间成员资料"
            : "Read and update Space member profiles"
          : zh
            ? "查看空间成员信息"
            : "Read Space member profiles",
      };
    }
    if (path === "/.meta") {
      return {
        highRisk: rw,
        label: rw
          ? zh
            ? "读写空间元数据"
            : "Read and write Space metadata"
          : zh
            ? "读取空间元数据"
            : "Read Space metadata",
      };
    }
    if (path === "/data/apps") {
      return {
        highRisk: false,
        label: rw
          ? zh
            ? "管理空间内的应用包"
            : "Manage Space app packages"
          : zh
            ? "查看空间内的应用包"
            : "Browse Space app packages",
      };
    }
    if (path.startsWith("/data/.config/")) {
      const cfgName = path.slice("/data/.config/".length);
      return {
        highRisk: false,
        label: rw
          ? zh
            ? `读写配置数据（${cfgName}）`
            : `Read and write configuration (${cfgName})`
          : zh
            ? `读取配置数据（${cfgName}）`
            : `Read configuration (${cfgName})`,
      };
    }
    return {
      highRisk: false,
      label: rw
        ? zh
          ? `读写空间路径 ${path}`
          : `Read and write ${path}`
        : zh
          ? `只读访问路径 ${path}`
          : `Read ${path}`,
    };
  }

  const staticMap: Record<string, [string, string]> = {
    "io:shell": ["Run local shell commands", "执行本地终端命令"],
    "io:media:microphone": ["Use microphone audio input", "使用麦克风录音"],
    "fs:local": ["Use app-private local storage", "使用应用私有本地存储"],
    "srv:connect:kernel.portal.pick@1": ["Pick or save files and folders", "选择或保存文件与文件夹"],
    "srv:connect:kernel.portal.open@1": ["Open files in another app", "调用其他应用打开文件"],
    "srv:connect:kernel.pkg.read@1": ["View installed applications", "查看已安装的应用列表"],
    "srv:connect:kernel.pkg.manage@1": ["Install, update, or uninstall apps", "安装、更新或卸载应用"],
    "srv:connect:kernel.spaces.read@1": ["View joined Spaces", "查看已加入的空间列表"],
    "srv:connect:kernel.host.prefs.read@1": ["Read appearance and language preferences", "读取外观与语言偏好"],
    "srv:connect:kernel.host.prefs.write@1": ["Change appearance and language preferences", "修改外观与语言偏好"],
    "srv:connect:kernel.host.assets.read@1": ["Read workspace wallpaper assets", "读取工作区壁纸资源"],
    "srv:connect:kernel.host.assets.write@1": ["Change workspace wallpaper assets", "修改工作区壁纸资源"],
    "srv:connect:kernel.host.node@1": ["View device and sync status", "查看当前设备与同步状态"],
    "srv:connect:kernel.host.storage@1": ["Manage local storage quota and cache", "管理本地存储配额与缓存"],
    "srv:connect:kernel.permissions.read@1": ["View application permissions", "查看应用权限列表"],
    "srv:connect:kernel.permissions.manage@1": [
      "Review and change application permissions",
      "管理并修改应用权限",
    ],
    "srv:connect:kernel.wm@1": ["Manage workspace windows", "管理工作区窗口布局"],
    "srv:connect:kernel.domains.governance@1": [
      "Manage Space members, roles, and invitations",
      "管理空间成员、角色与邀请",
    ],
    "srv:connect:kernel.domains.read@1": ["Read Space info and permissions", "读取空间信息与权限"],
    "srv:connect:kernel.domains.all.read@1": ["Read info for all joined Spaces", "读取所有已加入空间的信息"],
    "srv:connect:kernel.domains.children.read@1": ["Read Space sub-channels and rooms", "读取空间下的子频道与分区"],
    "srv:connect:kernel.domains.children.manage@1": [
      "Create and manage Space sub-channels",
      "创建与管理空间下的子频道",
    ],
    "srv:connect:kernel.notifications.hint@1": [
      "Send encrypted push notification alerts for active spaces",
      "向已授权空间成员发送端到端加密消息提醒",
    ],
    "srv:connect:kernel.portal.security.space@1": [
      "Trigger Space creation, join, or removal dialogs",
      "触发创建、加入或移除空间操作",
    ],
    "srv:connect:kernel.portal.security.account@1": [
      "Trigger account and device management dialogs",
      "触发账号与设备管理操作",
    ],
  };

  const entry = staticMap[cap];
  if (entry) {
    return { highRisk, label: zh ? entry[1] : entry[0] };
  }
  if (cap.startsWith("srv:connect:")) {
    const svc = cap.slice("srv:connect:".length);
    return {
      highRisk,
      label: zh ? `连接服务 ${svc}` : `Connect to service ${svc}`,
    };
  }
  return { highRisk, label: cap };
}

export function describePermissionTarget(
  target: PermissionTargetInput,
  locale: "en" | "zh",
): { label: string; technical: string } {
  const zh = locale === "zh";
  if (target.kind === "httpEndpoint") {
    const url = `${target.scheme}://${target.host}:${target.port}`;
    return {
      label: zh ? `连接外部地址 ${url}` : `Connect to ${url}`,
      technical: url,
    };
  }
  if (target.kind === "capability") {
    return {
      label: describeCapability(target.key, locale).label,
      technical: target.key,
    };
  }
  return {
    label: zh ? "访问已选择的文件句柄" : "Access selected file handle",
    technical: `handle:${target.handleId}`,
  };
}
