# VIGILANCE — DESIGN.md

> 先出规范，再出代码。

**项目**：VIGILANCE 数字取证控制台  
**定位**：深色编辑风取证工作台，信息密度 Stripe 级 + 克制动效 Apple 级 + 骨架 Linear 级  
**基调**：深色但不冷峻、技术但不赛博、信息密度高但可读可信；绝不霓虹、绝不朋克、绝不营销感

---

## 1. Visual Theme & Atmosphere

**Style**: Dark Editorial × Design System × Forensic Console  
**Keywords**: 克制、编辑、取证、精密、可读、可信  
**Feel**: 一本打开的深色取证手册；卡片与表格是主体，动效只在 2–3 处签名位出现（数据入口确认、基线校验、严重告警），其余区域安静。

**Interaction Tier**: L2 流畅交互（滚动 reveal + hover/焦点反馈）。L3（pin/自定义光标/页面转场）不启用，避免干扰取证专注。

---

## 2. Color Palette & Roles

所有颜色通过 CSS 变量引用，**严格禁止硬编码 hex**。

```css
:root {
  /* Backgrounds */
  --bg: #08090b;
  --bg-2: #060709;
  --surface-1: #0b0d0f;
  --surface-2: #101216;
  --surface-3: #16191f;
  --surface-hover: #1c1f26;
  --surface-raised: #14171c;

  /* Borders */
  --border: #1c1f26;
  --border-strong: #2a2e36;
  --border-accent: rgba(200, 250, 107, 0.30);
  --border-focus: #c8fa6b;

  /* Text — 四级层次 */
  --text-1: #e8eaed;
  --text-2: #b9bec6;
  --text-3: #8d909c;
  --text-4: #60636f;

  /* Accent — signal-lime 主色，info/警告/危险为辅助，仅用在强调位 */
  --accent: #c8fa6b;
  --accent-hover: #d9fc8f;
  --accent-soft: rgba(200, 250, 107, 0.10);
  --accent-rgb: 200, 250, 107;

  --info: #22d3ee;
  --info-soft: rgba(34, 211, 238, 0.10);

  --warning: #fbbf24;
  --warning-soft: rgba(251, 191, 36, 0.10);

  --danger: #f87171;
  --danger-soft: rgba(248, 113, 113, 0.10);

  --success: #34d399;
  --success-soft: rgba(52, 211, 153, 0.10);

  /* Semantic status */
  --ok: var(--success);
  --mismatch: var(--danger);
  --partial: var(--warning);
  --pending: var(--text-3);
}
```

**Color Rules**:
- 同一页面只有一种强调色系主导（signal-lime）；冷青/暖橙不混用。
- 渐变不使用；大面积着色一律用 surface。
- 文字按层级：标题 `--text-1`、正文 `--text-2`、辅助 `--text-3`、标签/占位 `--text-4`。
- 状态语义：成功/匹配 `success`，不匹配/危险 `danger`，部分/中度 `warning`，待定 `pending`。

---

## 3. Typography Rules

**Font Stack**（已接入，不再新增）:
```css
--font-ui: 'Instrument Sans', system-ui, -apple-system, 'Segoe UI', Roboto, 'Noto Sans SC', sans-serif;
--font-serif: 'Newsreader', 'Noto Serif SC', Georgia, serif;
--font-mono: 'IBM Plex Mono', ui-monospace, 'SF Mono', Menlo, monospace;
```

| Role | Font | Size | Weight | Line Height | Letter Spacing |
|------|------|------|--------|-------------|----------------|
| Page H1 | Newsreader | `clamp(24px, 1.5rem, 2rem)` | 600 | 1.1 | -0.02em |
| Section H2 | Instrument Sans | `clamp(18px, 1.125rem, 1.5rem)` | 600 | 1.2 | -0.01em |
| H3 | Instrument Sans | 14px | 600 | 1.3 | -0.01em |
| Eyebrow | Instrument Sans | 11px | 500 | 1.4 | 0.08em (uppercase) |
| Body | Instrument Sans | 13px | 400 | 1.6 | 0 |
| Small | Instrument Sans | 11px | 500 | 1.5 | 0 |
| Code / Mono | IBM Plex Mono | 11px | 400 | 1.5 | 0 |
| Stat Value | IBM Plex Mono | `clamp(16px, 1rem, 1.25rem)` | 500 | 1.2 | 0 |

**Typography Rules**:
- 正文 heading 一律 Instrument Sans；Newsreader 仅用于页面/卡片主标题。
- 代码、哈希、时间戳、IP 一律 IBM Plex Mono。
- 中文时 fallback Noto Sans SC，行高 ≥ 1.7。
- **NEVER**: Arial, Times New Roman, Comic Sans, 艺术字体。
- 不在正文使用 serif。

---

## 4. Component Stylings

### Buttons
`Button` 组件统一：`rounded-lg`，`font-semibold`，`transition-colors`，有 `hover` + `focus-visible`（`outline-2 outline-vig-accent outline-offset-2`）。`variant="primary"` 填充 signal-lime；`variant="secondary"` 浮雕 surface；`variant="outline"` 边框；`variant="danger"` 危险色填充。禁用态 `opacity-60 cursor-not-allowed`，不位移。

### Cards
`Card`：`rounded-xl border border-vig-border bg-vig-surface/75 p-4`，hover `bg-vig-surface/90 border-vig-border-strong`，无投影（取证卡片不发光）。`CardHeader`：`eyebrow`（小，大写，字间距）+ `title` + 可选 `subtitle`/`action`。

### Badge
`Badge`：`rounded-md border font-mono font-medium uppercase tracking-[0.08em]`，变体：`MATCH/success`、`MISMATCH/danger`、`MEDIUM/warning`、`INFO/info`、`ACTIVE/ARCHIVED/MANUAL` 灰。`dot` 仅用在状态指示。

### Table
`Table`：`overflow-x-auto` 外层，`text-xs`，表头 `border-b border-vig-border bg-vig-bg/70 text-vig-text-muted`，行 `border-b border-vig-border/60 hover:bg-vig-accent/[0.045]`，单元格 `text-vig-text-secondary`，重要值 `text-vig-text-primary`。

### Input / Select / Textarea
`h-9 rounded-lg border bg-vig-bg/65 text-vig-text-primary`，focus `border-vig-accent/70 focus:ring-2 focus:ring-vig-accent/10`，错误 `border-vig-danger/70 focus:ring-vig-danger/15`。标签 `field-label block text-xs`。

### Modal / Drawer
Portaled 到 `document.body`，`role="dialog"`，Escape 关闭，`max-h-[92dvh]`，内部 `overflow-y-auto`，有 `footer` 时按钮右对齐（取消/确认）。

### HashDisplay
`inline-flex font-mono text-xs`，可复制，长哈希 `truncate` 模式。

---

## 5. Layout Principles

- 容器：`max-width` 不限制全宽工作台，卡片内部 `max-w-5xl`；窄屏（`< 640px`）边距 `px-4`，卡片 `p-3`。
- 间距沿用 4px 梯度：卡片内 `p-3/p-4`，组件间 `gap-2.5/gap-3`，section 之间 `space-y-4/space-y-6`。
- 网格：概览统计 `grid-cols-2 xl:grid-cols-4`；对比卡片 `grid-cols-1 md:grid-cols-2 lg:grid-cols-3`；表单 `sm:grid-cols-3 sm:items-end`。
- 表格与队列区必须可横向滚动（`overflow-x-auto`），禁止页面横向溢出。

---

## 6. Depth & Elevation

深色语境下**少用投影，多用表面层级**。

| Level | Treatment | Use |
|-------|-----------|-----|
| Flat | 无 border 无 shadow | 背景装饰 |
| Bordered | `1px solid var(--border)` | 默认卡片、输入框、表格 |
| Bordered Hover | `border-vig-border-strong` + 轻微位移 | 卡片/行悬停 |
| Focus | `outline-2 outline-vig-accent outline-offset-2` | 交互元素焦点 |
| Glow | **禁止**（取证风格不允许发光边框）| — |

禁止多层重叠投影、巨大模糊、`shadow-sky-950/20` 等赛博效果。

---

## 7. Animation & Interaction

**Motion Philosophy**: 编辑风骨架 + 克制签名时刻。入场 `fadeUp`（`opacity 0 → 1, translateY 16px → 0, 0.6s cubic-bezier(.16,1,.3,1)`），子元素 `stagger 0.08s`；卡片 hover `surface 提亮 + 边框加深 + translateY(-2px)`；主按钮 hover `translateY(-1px)` + signal-lime hover 色；链接底线滑开。

**Reduced Motion（必实现）**:
```css
@media (prefers-reduced-motion: reduce) {
  *, *::before, *::after {
    animation-duration: 0.01ms !important;
    animation-iteration-count: 1 !important;
    transition-duration: 0.01ms !important;
    scroll-behavior: auto !important;
  }
  .reveal { opacity: 1; animation: none; }
}
```

**Timing tokens**: `--dur-fast: 0.12s`，`--dur-mid: 0.22s`，`--dur-reveal: 0.6s`，`--ease: cubic-bezier(.2,0,0,1)`。

**每个可交互元素必须有 hover + focus-visible**。入场动画至少 L1 级 fadeIn。

---

## 8. Do's and Don'ts

### Do
- ✅ 所有颜色通过 CSS 变量，无硬编码 hex。
- ✅ 信息节奏靠字重、间距、层级建立，不靠颜色堆砌。
- ✅ 卡片 hover 只做 "surface 提亮 + 边框加深 + 上浮 2px"，不变色不发光。
- ✅ 哈希、时间戳、IP、状态码用 IBM Plex Mono。
- ✅ 每个 section 有 eyebrow + H2 三件套。
- ✅ 移动端 `< 640px` 单列、侧边栏折叠、触摸目标 ≥ 44×44px。

### Don't
- ❌ 不要霓虹色、饱和大色块、发光边框（这不是赛博风格）。
- ❌ 不要堆叠 4 个以上颜色；signal-lime + 四级灰 + 状态色即为全部。
- ❌ 不要给卡片加厚投影或 `shadow-sky-950/20`。
- ❌ 不要用 emoji（取证气质不合）。
- ❌ 不要在正文使用 serif 或艺术字体。
- ❌ 不要让页面出现横向溢出。
- ❌ 不要在 `prefers-reduced-motion` 下保留动画。

---

## 9. Responsive Behavior

| Name | Width | Key Changes |
|------|-------|-------------|
| Desktop | ≥ 1024px | 4 列统计、3 列对比卡、完整侧边栏 |
| Tablet | 640–1023px | 2 列统计、2 列卡、侧边栏可折叠 |
| Mobile | < 640px | 单列统计、单列卡、侧边栏抽屉、表格横向滚动、触摸目标 ≥ 44px |

**Nav 移动端折叠**：Sidebar 已实现 `mobileOpen` 抽屉，TopBar 保留搜索与案例选择器。

---

## 附：遗留需清理项（与本规范不符）

- `src/components/investigation/InvestigationCard.tsx`：`bg-[#111827]`、`hover:border-sky-500/60`、`hover:shadow-sky-950/20` → 替换为 Card 规范。
- `src/components/investigation/EvidenceCard.tsx`：`bg-[#111827]`、`border-[#1e293b]`、`hover:border-slate-700` → 替换为 Card 规范。
- `src/pages/Reports.tsx`：`bg-[#0b0d08]` → 替换为 surface token。
- 图表原始 hex（`#c8fa6b`、`#343c4b` 等）：保留在图表填充可接受，但 UI 边框/文字不得硬编码 hex。
- 缺少全局 `prefers-reduced-motion` 覆盖与 `focus-visible` 统一。
