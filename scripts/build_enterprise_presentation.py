#!/home/john/Desktop/drive-venv/bin/python
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from google.oauth2.credentials import Credentials
from googleapiclient.discovery import build
from googleapiclient.http import MediaFileUpload
from pptx import Presentation
from pptx.dml.color import RGBColor
from pptx.enum.shapes import MSO_AUTO_SHAPE_TYPE
from pptx.enum.text import MSO_ANCHOR, PP_ALIGN
from pptx.util import Inches, Pt


ROOT = Path("/home/john/Desktop/nis2-guardian-tool")
PUBLIC_DIR = ROOT / "public"
ASSETS_DIR = ROOT / "presentation-assets"
SCREENS_DIR = ASSETS_DIR / "screens"
OUTPUT_PPTX = ASSETS_DIR / "NIS2_Guardian_Enterprise_Presentation.pptx"
GOOGLE_AUTH_DIR = Path("/home/john/google-docs-auth")
TOKEN_FILE = GOOGLE_AUTH_DIR / "token.json"
SCOPES = ["https://www.googleapis.com/auth/drive"]

SLIDE_W = Inches(13.333)
SLIDE_H = Inches(7.5)

BG = RGBColor(9, 13, 20)
PANEL = RGBColor(17, 24, 36)
PANEL_2 = RGBColor(10, 17, 28)
ACCENT = RGBColor(44, 120, 255)
ACCENT_2 = RGBColor(84, 178, 255)
TEXT = RGBColor(242, 238, 230)
MUTED = RGBColor(163, 172, 186)
LINE = RGBColor(43, 62, 91)
WARN = RGBColor(239, 68, 35)
OK = RGBColor(34, 197, 94)


@dataclass
class DeckImage:
    path: Path
    caption: str


def set_background(slide, color=BG):
    fill = slide.background.fill
    fill.solid()
    fill.fore_color.rgb = color


def add_rect(slide, x, y, w, h, fill_color, line_color=None, radius=False):
    shape_type = MSO_AUTO_SHAPE_TYPE.ROUNDED_RECTANGLE if radius else MSO_AUTO_SHAPE_TYPE.RECTANGLE
    shape = slide.shapes.add_shape(shape_type, x, y, w, h)
    shape.fill.solid()
    shape.fill.fore_color.rgb = fill_color
    shape.line.color.rgb = line_color or fill_color
    return shape


def add_text(slide, x, y, w, h, text, size=20, color=TEXT, bold=False, font="Aptos", align=PP_ALIGN.LEFT):
    box = slide.shapes.add_textbox(x, y, w, h)
    frame = box.text_frame
    frame.clear()
    frame.word_wrap = True
    frame.vertical_anchor = MSO_ANCHOR.TOP
    p = frame.paragraphs[0]
    p.alignment = align
    run = p.add_run()
    run.text = text
    run.font.name = font
    run.font.size = Pt(size)
    run.font.bold = bold
    run.font.color.rgb = color
    return box


def add_bullets(slide, x, y, w, h, bullets, size=18, color=TEXT):
    box = slide.shapes.add_textbox(x, y, w, h)
    frame = box.text_frame
    frame.clear()
    frame.word_wrap = True
    for idx, item in enumerate(bullets):
        p = frame.paragraphs[0] if idx == 0 else frame.add_paragraph()
        p.text = item
        p.level = 0
        p.space_after = Pt(8)
        p.font.name = "Aptos"
        p.font.size = Pt(size)
        p.font.color.rgb = color
    return box


def add_header(slide, eyebrow, title, subtitle=""):
    add_text(slide, Inches(0.7), Inches(0.45), Inches(2.5), Inches(0.3), eyebrow.upper(), size=11, color=ACCENT_2, bold=True)
    add_text(slide, Inches(0.7), Inches(0.8), Inches(6.2), Inches(0.9), title, size=27, bold=True)
    if subtitle:
        add_text(slide, Inches(0.7), Inches(1.45), Inches(7.8), Inches(0.5), subtitle, size=13, color=MUTED)
    slide.shapes.add_connector(1, Inches(0.7), Inches(1.95), Inches(12.5), Inches(1.95)).line.color.rgb = LINE


def add_footer(slide, page_number):
    add_text(slide, Inches(11.95), Inches(7.0), Inches(0.7), Inches(0.25), str(page_number), size=9, color=MUTED, align=PP_ALIGN.RIGHT)
    add_text(slide, Inches(0.7), Inches(7.0), Inches(2.0), Inches(0.25), "AINOESIS | NIS2 Guardian", size=9, color=MUTED)


def add_image(slide, image: DeckImage, x, y, w):
    pic = slide.shapes.add_picture(str(image.path), x, y, width=w)
    add_text(slide, x, y + pic.height + Inches(0.08), w, Inches(0.22), image.caption, size=9, color=MUTED)
    return pic


def add_logo(slide):
    slide.shapes.add_picture(str(PUBLIC_DIR / "nis2-guardian-icon.png"), Inches(11.8), Inches(0.45), width=Inches(0.5))


def cover_slide(prs: Presentation):
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    set_background(slide)
    add_rect(slide, Inches(0), Inches(0), Inches(13.333), Inches(7.5), PANEL_2)
    add_rect(slide, Inches(0.6), Inches(0.55), Inches(5.4), Inches(6.2), PANEL, LINE)
    slide.shapes.add_picture(str(PUBLIC_DIR / "nis2-guardian-icon.png"), Inches(0.95), Inches(0.95), width=Inches(0.8))
    slide.shapes.add_picture(str(PUBLIC_DIR / "ainoesis-logo.png"), Inches(9.6), Inches(6.15), width=Inches(2.2))
    add_text(slide, Inches(0.95), Inches(1.95), Inches(4.6), Inches(1.8), "NIS2 Guardian", size=29, bold=True)
    add_text(slide, Inches(0.95), Inches(2.95), Inches(4.8), Inches(1.6), "Enterprise presentation\nfor continuous security validation", size=18, color=MUTED)
    add_text(slide, Inches(0.95), Inches(4.85), Inches(4.4), Inches(1.0), "Local-first tactical validation console for large attack surfaces, operational drift, and audit-ready reporting.", size=14)
    add_rect(slide, Inches(6.4), Inches(0.75), Inches(6.15), Inches(5.45), BG, LINE)
    slide.shapes.add_picture(str(SCREENS_DIR / "overview.png"), Inches(6.7), Inches(1.0), width=Inches(5.55))
    add_text(slide, Inches(6.72), Inches(5.95), Inches(5.2), Inches(0.4), "Live local build captured from the installed desktop runtime", size=10, color=MUTED)


def content_slide(prs: Presentation, page, eyebrow, title, subtitle="", bullets=None, image=None, side_note=None):
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    set_background(slide)
    add_logo(slide)
    add_header(slide, eyebrow, title, subtitle)
    if bullets:
        add_bullets(slide, Inches(0.8), Inches(2.25), Inches(4.6), Inches(3.9), bullets, size=18)
    if image:
        add_rect(slide, Inches(5.45), Inches(2.2), Inches(7.0), Inches(3.95), PANEL, LINE)
        add_image(slide, image, Inches(5.7), Inches(2.42), Inches(6.5))
    if side_note:
        add_rect(slide, Inches(0.8), Inches(5.95), Inches(11.5), Inches(0.65), PANEL_2, LINE)
        add_text(slide, Inches(1.0), Inches(6.12), Inches(11.0), Inches(0.28), side_note, size=11, color=ACCENT_2)
    add_footer(slide, page)
    return slide


def architecture_slide(prs: Presentation, page):
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    set_background(slide)
    add_logo(slide)
    add_header(slide, "Architecture", "Local-first deployment for enterprise-controlled validation", "The runtime stays close to the operator while preserving repeatability and reporting.")

    nodes = [
        (Inches(0.9), Inches(2.4), Inches(2.6), Inches(1.0), "Operator Console", "Desktop UI, local state, export controls"),
        (Inches(4.0), Inches(2.4), Inches(2.8), Inches(1.0), "Embedded Runtime", "Local server, scheduling, workflow orchestration"),
        (Inches(7.3), Inches(2.4), Inches(2.6), Inches(1.0), "Validation Engines", "Scans, findings, threat enrichment"),
        (Inches(10.2), Inches(2.4), Inches(2.2), Inches(1.0), "Outputs", "Reports, queues, analyst evidence"),
    ]
    for x, y, w, h, title, desc in nodes:
        add_rect(slide, x, y, w, h, PANEL, LINE, radius=True)
        add_text(slide, x + Inches(0.15), y + Inches(0.12), w - Inches(0.3), Inches(0.24), title, size=16, bold=True)
        add_text(slide, x + Inches(0.15), y + Inches(0.42), w - Inches(0.3), Inches(0.4), desc, size=11, color=MUTED)

    for start, end in [
        (Inches(3.5), Inches(5.95)),
        (Inches(6.85), Inches(9.25)),
        (Inches(9.95), Inches(10.15)),
    ]:
        line = slide.shapes.add_connector(1, start, Inches(2.9), end, Inches(2.9))
        line.line.color.rgb = ACCENT
        line.line.width = Pt(2.2)

    add_rect(slide, Inches(0.9), Inches(4.55), Inches(11.45), Inches(1.35), PANEL_2, LINE)
    add_text(slide, Inches(1.1), Inches(4.8), Inches(3.2), Inches(0.28), "Why this matters", size=12, color=ACCENT_2, bold=True)
    add_bullets(
        slide,
        Inches(1.1),
        Inches(5.1),
        Inches(10.9),
        Inches(0.7),
        [
            "No dependency on a browser SaaS front-end for daily operations.",
            "Operators keep evidence, state, and scheduling in a workstation-controlled runtime.",
            "The model fits high-scrutiny environments that need repeatable checks and local oversight.",
        ],
        size=12,
        color=TEXT,
    )
    add_footer(slide, page)


def differentiators_slide(prs: Presentation, page):
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    set_background(slide)
    add_logo(slide)
    add_header(slide, "Differentiators", "What makes NIS2 Guardian credible in a large enterprise")

    cards = [
        ("Local-first control", "Keeps the operator console and runtime close to enterprise-controlled endpoints and evidence."),
        ("Unified workflow", "Targets, scans, findings, threat intelligence, scheduling, and reporting sit in one operational surface."),
        ("Actionable context", "Pairs raw findings with lifecycle state, risk deltas, and remediation direction instead of alert sprawl."),
        ("Audit-ready posture", "Turns repeated scans into evidence that can support governance, review, and external scrutiny."),
        ("Analyst efficiency", "Shortens handoffs between operations, security, and reporting teams."),
        ("Enterprise fit", "Supports repeatable validation across public perimeter, APIs, internal ranges, and recurring schedules."),
    ]

    positions = [
        (Inches(0.8), Inches(2.3)), (Inches(4.55), Inches(2.3)), (Inches(8.3), Inches(2.3)),
        (Inches(0.8), Inches(4.3)), (Inches(4.55), Inches(4.3)), (Inches(8.3), Inches(4.3)),
    ]
    for (title, desc), (x, y) in zip(cards, positions):
        add_rect(slide, x, y, Inches(3.1), Inches(1.45), PANEL, LINE, radius=True)
        add_text(slide, x + Inches(0.15), y + Inches(0.15), Inches(2.8), Inches(0.28), title, size=15, bold=True)
        add_text(slide, x + Inches(0.15), y + Inches(0.5), Inches(2.75), Inches(0.7), desc, size=11, color=MUTED)

    add_footer(slide, page)


def pilot_slide(prs: Presentation, page):
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    set_background(slide)
    add_logo(slide)
    add_header(slide, "Next step", "Proposed enterprise pilot structure", "A focused rollout can validate fit quickly without requiring a broad platform migration.")

    phases = [
        ("1. Scope", "Select 3-5 target groups: public perimeter, APIs, and one internal range."),
        ("2. Baseline", "Capture initial scans, seed findings, and align ownership for remediation."),
        ("3. Operate", "Run scheduled validation and threat monitoring for 30 days."),
        ("4. Review", "Measure evidence quality, operational effort, and governance value."),
    ]
    y = Inches(2.35)
    for idx, (title, desc) in enumerate(phases):
        add_rect(slide, Inches(0.95), y + Inches(idx * 1.0), Inches(4.8), Inches(0.76), PANEL, LINE, radius=True)
        add_text(slide, Inches(1.15), y + Inches(idx * 1.0) + Inches(0.12), Inches(1.4), Inches(0.2), title, size=14, bold=True)
        add_text(slide, Inches(2.55), y + Inches(idx * 1.0) + Inches(0.12), Inches(3.0), Inches(0.36), desc, size=11, color=MUTED)

    add_rect(slide, Inches(6.15), Inches(2.35), Inches(5.35), Inches(3.85), PANEL_2, LINE)
    add_text(slide, Inches(6.4), Inches(2.6), Inches(2.2), Inches(0.25), "Success criteria", size=13, color=ACCENT_2, bold=True)
    add_bullets(
        slide,
        Inches(6.4),
        Inches(2.95),
        Inches(4.8),
        Inches(2.5),
        [
            "Repeatable scans across agreed target groups",
            "Clear findings lifecycle and remediation tracking",
            "Operationally useful threat-to-target mapping",
            "Audit-ready reporting acceptable to stakeholder review",
            "Viable operator workflow for an enterprise security team",
        ],
        size=14,
    )
    add_footer(slide, page)


def create_presentation():
    prs = Presentation()
    prs.slide_width = SLIDE_W
    prs.slide_height = SLIDE_H

    images = {
        "overview": DeckImage(SCREENS_DIR / "overview.png", "Console overview from the installed desktop application"),
        "targets": DeckImage(SCREENS_DIR / "targets.png", "Target management view with scope and profile baselines"),
        "vulnerabilities": DeckImage(SCREENS_DIR / "vulnerabilities.png", "Findings lifecycle with severity and status context"),
        "threat": DeckImage(SCREENS_DIR / "threat-intel.png", "Threat monitoring and exposure mapping"),
        "schedule": DeckImage(SCREENS_DIR / "schedule.png", "Scheduled queue for recurring validation"),
        "reports": DeckImage(SCREENS_DIR / "reports.png", "Reporting and export surface"),
    }

    cover_slide(prs)
    content_slide(
        prs,
        2,
        "Executive context",
        "Why large enterprises need continuous validation now",
        "NIS2 raises accountability from technical teams to executive oversight. Point-in-time testing is not enough when the attack surface changes every week.",
        [
            "Annual or ad-hoc assessments leave long windows of drift.",
            "Security teams need repeatable evidence, not isolated screenshots and spreadsheets.",
            "Operators, risk owners, and leadership need one current view of exposure and change.",
        ],
        side_note="This presentation uses live captures from the current local build of NIS2 Guardian, combined with product and runtime inspection.",
    )
    content_slide(
        prs,
        3,
        "Product",
        "A tactical validation console for operational security teams",
        "NIS2 Guardian combines target management, scan orchestration, findings review, threat monitoring, and reporting in one local-first desktop runtime.",
        [
            "Designed for recurring validation rather than one-off scans.",
            "Supports multiple target classes: domains, IPs, ranges, and service groups.",
            "Bridges operator workflow with evidence outputs suitable for management and audit review.",
        ],
        image=images["overview"],
        side_note="The application runs as an installed Electron desktop app with an embedded local runtime server.",
    )
    content_slide(
        prs,
        4,
        "Workflow",
        "Targets become repeatable validation baselines",
        "Teams can define named target groups, assign profiles, and track risk and findings over time.",
        [
            "Target records keep scope, ports, schedule preference, and previous run context together.",
            "Profiles such as Quick, Balanced, and Stealth support different operational depths.",
            "This structure is suitable for large estates that need predictable, repeated checks.",
        ],
        image=images["targets"],
        side_note="This is the layer where enterprise segmentation and ownership can be reflected cleanly.",
    )
    content_slide(
        prs,
        5,
        "Findings",
        "Review, prioritize, and track remediation lifecycle",
        "The findings view is designed to compress review time while preserving evidence and operational context.",
        [
            "Severity, status, asset, port, and chronology are visible in one analyst queue.",
            "New, Open, and Fixed states make movement measurable between runs.",
            "Trend and lifecycle summaries support risk review without losing technical fidelity.",
        ],
        image=images["vulnerabilities"],
        side_note="The goal is not more alerts. The goal is faster interpretation and cleaner remediation follow-through.",
    )
    content_slide(
        prs,
        6,
        "Threat monitoring",
        "Threat intelligence is mapped back to your targets",
        "Public defensive feeds become more useful when they are filtered through the actual environment under review.",
        [
            "Advisories can be prioritized by severity, exploitation signal, and exposure likelihood.",
            "The console surfaces immediate analyst focus instead of a raw feed dump.",
            "Target mapping helps teams move from intelligence awareness to operational action.",
        ],
        image=images["threat"],
        side_note="This is where the product begins to connect validation output with current external threat pressure.",
    )
    content_slide(
        prs,
        7,
        "Operations",
        "Recurring validation is built into the workflow",
        "The scheduling queue supports repeatability without asking analysts to rebuild the same tasks manually.",
        [
            "Operators can run now, pause, resume, or remove scheduled checks.",
            "Scheduled runs create a rhythm for drift detection and control verification.",
            "This is a better fit for enterprise programs than ad-hoc scan execution.",
        ],
        image=images["schedule"],
        side_note="Repeatability is essential when the buyer expects governance value, not only technical activity.",
    )
    content_slide(
        prs,
        8,
        "Reporting",
        "Evidence can be exported into stakeholder-friendly outputs",
        "A validation program only scales if the evidence can leave the operator console in a form other teams can consume.",
        [
            "Severity and lifecycle summaries are already organized for report generation.",
            "Export capability supports internal review, management communication, and audit preparation.",
            "The reporting layer closes the gap between technical checks and governance outputs.",
        ],
        image=images["reports"],
        side_note="For enterprise buyers, reporting is part of the product, not an afterthought.",
    )
    architecture_slide(prs, 9)
    differentiators_slide(prs, 10)
    pilot_slide(prs, 11)

    ASSETS_DIR.mkdir(parents=True, exist_ok=True)
    prs.save(str(OUTPUT_PPTX))
    return OUTPUT_PPTX


def upload_to_drive(path: Path):
    creds = Credentials.from_authorized_user_file(str(TOKEN_FILE), SCOPES)
    drive = build("drive", "v3", credentials=creds)
    metadata = {
        "name": path.name,
        "mimeType": "application/vnd.openxmlformats-officedocument.presentationml.presentation",
    }
    media = MediaFileUpload(str(path), mimetype=metadata["mimeType"], resumable=False)
    created = drive.files().create(
        body=metadata,
        media_body=media,
        fields="id,name,webViewLink,webContentLink,createdTime,mimeType",
    ).execute()
    return created


def main():
    output = create_presentation()
    created = upload_to_drive(output)
    print(f"pptx_path={output}")
    for key in ["id", "name", "mimeType", "webViewLink", "webContentLink", "createdTime"]:
        print(f"{key}={created.get(key)}")


if __name__ == "__main__":
    main()
