import { Square } from "lucide-solid";

export {
  AlertTriangle as AlertTriangleIcon,
  AppWindow as AppWindowIcon,
  Archive as ArchiveIcon,
  ArrowDown as ArrowDownIcon,
  ArrowLeft as ArrowLeftIcon,
  ArrowRight as ArrowRightIcon,
  ArrowUp as ArrowUpIcon,
  AtSign as AtSignIcon,
  Brain as BrainIcon,
  Camera as CameraIcon,
  Check as CheckIcon,
  CheckCircle2 as CheckCircleIcon,
  ChevronDown as ChevronDownIcon,
  ChevronLeft as ChevronLeftIcon,
  ChevronRight as ChevronRightIcon,
  ClipboardPaste as PasteIcon,
  Code as CodeIcon,
  Columns2 as Columns2Icon,
  Contrast as ContrastIcon,
  Copy as CopyIcon,
  CornerUpLeft as CornerUpLeftIcon,
  Cpu as CpuIcon,
  Crown as CrownIcon,
  Download as DownloadIcon,
  Ellipsis as EllipsisIcon,
  ExternalLink as ExternalLinkIcon,
  Eye as EyeIcon,
  EyeOff as EyeOffIcon,
  File as FileIcon,
  FilePlus as FilePlusIcon,
  FileText as FileTextIcon,
  Film as FilmIcon,
  FlipHorizontal2 as FlipHorizontalIcon,
  Folder as FolderIcon,
  FolderInput as FolderInputIcon,
  FolderPlus as FolderPlusIcon,
  GitBranch as BranchIcon,
  GitMerge as MergeIcon,
  Globe as GlobeIcon,
  Grid2x2Plus as Grid2x2PlusIcon,
  HardDrive as HardDriveIcon,
  History as HistoryIcon,
  Image as ImageIcon,
  Info as InfoIcon,
  Keyboard as KeyboardIcon,
  Layers as LayersIcon,
  LayoutGrid as LayoutGridIcon,
  List as ListIcon,
  Lock as LockIcon,
  Maximize2 as Maximize2Icon,
  Menu as MenuIcon,
  MessageSquare as MessageSquareIcon,
  Minimize2 as CompressIcon,
  MoveHorizontal as MoveHorizontalIcon,
  Music as MusicIcon,
  Package as PackageIcon,
  PanelLeftClose as PanelLeftCloseIcon,
  PanelLeftOpen as PanelLeftOpenIcon,
  PanelRightClose as PanelRightCloseIcon,
  PanelRightOpen as PanelRightOpenIcon,
  Paperclip as PaperclipIcon,
  Pencil as EditIcon,
  Pin as PinIcon,
  PinOff as PinOffIcon,
  Plug as PlugIcon,
  Plus as PlusIcon,
  RefreshCw as RefreshCwIcon,
  RotateCcw as RotateCcwIcon,
  RotateCw as RotateCwIcon,
  Rows2 as Rows2Icon,
  Scissors as CutIcon,
  Search as SearchIcon,
  Server as ServerIcon,
  Shield as ShieldIcon,
  ShieldPlus as ShieldPlusIcon,
  SlidersHorizontal as SlidersIcon,
  Sparkles as SparklesIcon,
  Square as SquareIcon,
  SquareSplitHorizontal as SquareSplitHorizontalIcon,
  SquareSplitVertical as SquareSplitVerticalIcon,
  SquareTerminal as SquareTerminalIcon,
  Star as StarIcon,
  Terminal as TerminalIcon,
  Trash2 as TrashIcon,
  Undo2 as UndoIcon,
  Upload as UploadIcon,
  User as UserIcon,
  UserCog as UserCogIcon,
  UserMinus as UserMinusIcon,
  Users as UsersIcon,
  Volume2 as Volume2Icon,
  VolumeX as VolumeXIcon,
  Wrench as WrenchIcon,
  X as XIcon,
  Zap as ZapIcon,
  ZoomIn as ZoomInIcon,
  ZoomOut as ZoomOutIcon,
} from "lucide-solid";

export function StopIcon(props: { size?: number }) {
  return (
    <Square
      size={props.size ?? 11}
      fill="currentColor"
      strokeWidth={0}
      aria-hidden="true"
    />
  );
}

export function EjectIcon(props: {
  size?: number;
  strokeWidth?: number;
  class?: string;
}) {
  const size = () => props.size ?? 16;
  const strokeWidth = () => props.strokeWidth ?? 2;
  return (
    <svg
      width={size()}
      height={size()}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      stroke-width={strokeWidth()}
      stroke-linecap="round"
      stroke-linejoin="round"
      class={props.class}
      aria-hidden="true"
    >
      <path d="M5 18h14" />
      <path d="m12 5 7 9H5l7-9Z" />
    </svg>
  );
}
