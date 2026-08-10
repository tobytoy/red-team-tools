---
name: koboyo-icons
description: >
  Guide for finding, fetching, and utilizing 90,000+ hand-drawn free SVG icons
  from Koboyo Icons (https://koboyo.com/icons) for web development, UI design,
  documentation, security reports, and app building. Triggers whenever the user
  requests icons, hand-drawn vector graphics, SVG assets, UI icons, icon素材, or koboyo.
---

# Koboyo Icons — Hand-Drawn SVG Asset & Security UI Guide

[Koboyo Icons](https://koboyo.com/icons) is an extensive collection of **90,150+ free, hand-drawn SVG icons** categorized by groups, sub-groups, and synonyms. It provides an organic, friendly, human stroke aesthetic suitable for modern web applications, UI mockups, documents, and security assessment reports.

---

## 🌐 Verified Source & License

- **Official Website**: [https://koboyo.com/icons](https://koboyo.com/icons)
- **License**: Free for personal and commercial use. No attribution required, no sign-up, no seat counts ([License Details](https://koboyo.com/icons/license)).
- **AI Integration (MCP Endpoint)**: `https://api.koboyo.com/v1-mcp`
- **Format**: Scalable Vector Graphics (SVG) with `currentColor`.

---

## 🛠 Project Integration in Red Team Tools

In this repository, Koboyo icons are packaged and accessible via [src/koboyo_icons.py](file:///home/toby/projects/Github/red-team-tools/src/koboyo_icons.py).

### Quick Usage in Python

```python
from src.koboyo_icons import get_koboyo_svg, enhance_html_with_koboyo_icons

# 1. Fetch SVG Icon HTML string
shield_icon_html = get_koboyo_svg("shield-check", size=24, color="#F59E0B")

# 2. Upgrade Report HTML Emojis & Badges to Koboyo Icons
enhanced_html = enhance_html_with_koboyo_icons(raw_html)
```

---

## 🎨 Key Features & Aesthetic Characteristics

- **Hand-Drawn Vector Stroke**: Warm, expressive hand-drawn lines that add personality to digital interfaces.
- **Dynamic CSS Color Inheritance**: Uses `currentColor` so icons automatically inherit text color from parent HTML/CSS elements.
- **Micro-Scale & High Resolution**: Scalable from micro-badges (`16px`) up to hero illustrations (`128px+`).
- **Comprehensive Coverage**: 5 primary groups containing over 90,000 icons.

---

## 📂 Category & Synonym Cheat Sheet

| Primary Group | Icon Count | Sub-groups & Key Tags | Common Use Cases |
| :--- | :--- | :--- | :--- |
| **`face`** | ~848 | `smile`, `frown`, `angry`, `confused`, `blushing`, `dizzy`, `bored`, `emotions` | User feedback, avatars, status badges, reaction buttons |
| **`mark`** | ~8,407 | `icon`, `mark`, `math`, `solid`, `status`, `symbol`, `texture`, `check`, `alert` | UI badges, checklist marks, warning symbols, data tags |
| **`object`** | ~57,713 | `ai`, `tech`, `dev`, `business`, `commerce`, `food`, `health`, `tools`, `transport`, `nature`, `media`, `document`, `gaming`, `everyday` | Domain features, navigation items, product cards, file types |
| **`people`** | ~22,098 | `action`, `character`, `gesture`, `profession`, `workplace`, `sport`, `creative`, `person`, `group` | Team pages, user profiles, workflow steps, customer support |
| **`scene`** | ~1,084 | `uistate`, `vignette` | Empty states, 404 pages, onboarding slides, hero banners |

---

## 💻 Technical Integration Patterns

### 1. Inline HTML / SVG (`currentColor`)

Always ensure the SVG `stroke` or `fill` uses `currentColor` so the icon adopts the parent text color:

```html
<!-- Example: Hand-drawn Rocket Icon -->
<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" class="w-6 h-6 text-indigo-600 transition-transform duration-200 hover:scale-110">
  <path d="M12 2C12 2 16 6 16 12C16 16.5 13.5 20 12 22C10.5 20 8 16.5 8 12C12 2 12 2Z" />
  <path d="M12 15A2 2 0 1 0 12 11A2 2 0 0 0 12 15Z" />
</svg>
```

### 2. Base64 Data URI Embedding (For WeasyPrint / PDF Reports)

```python
import base64

def svg_to_data_uri(svg_string: str) -> str:
    b64_str = base64.b64encode(svg_string.encode('utf-8')).decode('utf-8')
    return f"data:image/svg+xml;base64,{b64_str}"
```
