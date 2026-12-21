//! Status item glyphs drawn at runtime: 36x36 RGBA (18 pt at 2x), black with alpha, used as
//! a template image so macOS tints it for light/dark menu bars.

use crate::model::IconState;

pub const SIZE: u32 = 36;
/// Pixels per point.
pub const SCALE: f64 = 2.0;

const FAINT: f32 = 0.28;
/// Supersampling per axis for anti-aliasing.
const SS: u32 = 4;

/// Shapes in pixel space; each returns coverage at a point (0 or 1).
#[derive(Clone, Copy)]
enum Shape {
    Disc { cx: f32, cy: f32, r: f32 },
    /// Ring band around (cx, cy) whose direction is within `half` radians of `dir`
    /// (radians, 0 = right, -PI/2 = up since y grows downward).
    Arc { cx: f32, cy: f32, r0: f32, r1: f32, dir: f32, half: f32 },
    /// Thick segment.
    Line { x0: f32, y0: f32, x1: f32, y1: f32, w: f32 },
}

impl Shape {
    fn hit(&self, x: f32, y: f32) -> bool {
        match *self {
            Shape::Disc { cx, cy, r } => (x - cx).powi(2) + (y - cy).powi(2) <= r * r,
            Shape::Arc { cx, cy, r0, r1, dir, half } => {
                let (dx, dy) = (x - cx, y - cy);
                let d = (dx * dx + dy * dy).sqrt();
                if d < r0 || d > r1 {
                    return false;
                }
                let mut a = dy.atan2(dx) - dir;
                while a > std::f32::consts::PI {
                    a -= std::f32::consts::TAU;
                }
                while a < -std::f32::consts::PI {
                    a += std::f32::consts::TAU;
                }
                a.abs() <= half
            }
            Shape::Line { x0, y0, x1, y1, w } => {
                let (vx, vy) = (x1 - x0, y1 - y0);
                let t = (((x - x0) * vx + (y - y0) * vy) / (vx * vx + vy * vy)).clamp(0.0, 1.0);
                let (px, py) = (x0 + t * vx - x, y0 + t * vy - y);
                px * px + py * py <= (w / 2.0).powi(2)
            }
        }
    }
}

struct Canvas {
    a: Vec<f32>,
}

impl Canvas {
    fn new() -> Self {
        Canvas { a: vec![0.0; (SIZE * SIZE) as usize] }
    }

    fn coverage(s: &Shape, px: u32, py: u32) -> f32 {
        let mut n = 0;
        for sy in 0..SS {
            for sx in 0..SS {
                let x = px as f32 + (sx as f32 + 0.5) / SS as f32;
                let y = py as f32 + (sy as f32 + 0.5) / SS as f32;
                if s.hit(x, y) {
                    n += 1;
                }
            }
        }
        n as f32 / (SS * SS) as f32
    }

    /// Paint with opacity `alpha` (max blend, so overlapping faint parts stay faint).
    fn fill(&mut self, s: Shape, alpha: f32) {
        for py in 0..SIZE {
            for px in 0..SIZE {
                let c = Self::coverage(&s, px, py) * alpha;
                let i = (py * SIZE + px) as usize;
                self.a[i] = self.a[i].max(c);
            }
        }
    }

    /// Erase (for the gap around a slash).
    fn clear(&mut self, s: Shape) {
        for py in 0..SIZE {
            for px in 0..SIZE {
                let c = Self::coverage(&s, px, py);
                let i = (py * SIZE + px) as usize;
                self.a[i] *= 1.0 - c;
            }
        }
    }

    fn rgba(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.a.len() * 4);
        for a in &self.a {
            out.extend_from_slice(&[0, 0, 0, (a.clamp(0.0, 1.0) * 255.0).round() as u8]);
        }
        out
    }
}

const UP: f32 = -std::f32::consts::FRAC_PI_2;
const QUARTER: f32 = std::f32::consts::FRAC_PI_4;

/// Wi-Fi fan: dot plus three arcs; `lit` arcs at full opacity, the rest faint.
fn wifi(c: &mut Canvas, lit: u8, dot: f32) {
    let (cx, cy) = (18.0, 29.0);
    c.fill(Shape::Disc { cx, cy, r: 3.3 }, dot);
    for (i, (r0, r1)) in [(7.5, 11.0), (14.0, 17.5), (20.5, 24.0)].into_iter().enumerate() {
        let a = if (i as u8) < lit { 1.0 } else { FAINT };
        c.fill(Shape::Arc { cx, cy, r0, r1, dir: UP, half: QUARTER }, a);
    }
}

/// Hotspot: dot with arcs radiating left and right.
fn hotspot(c: &mut Canvas) {
    let (cx, cy) = (18.0, 18.0);
    c.fill(Shape::Disc { cx, cy, r: 3.3 }, 1.0);
    for (r0, r1) in [(7.0, 10.3), (13.0, 16.3)] {
        for dir in [0.0, std::f32::consts::PI] {
            c.fill(Shape::Arc { cx, cy, r0, r1, dir, half: 0.75 }, 1.0);
        }
    }
}

fn slash(c: &mut Canvas) {
    let (x0, y0, x1, y1) = (7.0, 5.0, 29.0, 31.0);
    c.clear(Shape::Line { x0, y0, x1, y1, w: 7.0 });
    c.fill(Shape::Line { x0, y0, x1, y1, w: 3.0 }, 1.0);
}

/// Small "x" badge at the bottom right.
fn cross(c: &mut Canvas) {
    let (cx, cy, h) = (29.0, 29.0, 4.5);
    c.clear(Shape::Disc { cx, cy, r: 8.0 });
    c.fill(Shape::Line { x0: cx - h, y0: cy - h, x1: cx + h, y1: cy + h, w: 2.8 }, 1.0);
    c.fill(Shape::Line { x0: cx - h, y0: cy + h, x1: cx + h, y1: cy - h, w: 2.8 }, 1.0);
}

/// RGBA pixels (SIZE x SIZE) for a state; `frame` animates `Connecting` (0..=3).
pub fn render(state: IconState, frame: u8) -> Vec<u8> {
    let mut c = Canvas::new();
    match state {
        IconState::Connected(b) => wifi(&mut c, b.clamp(1, 3), 1.0),
        IconState::Connecting => wifi(&mut c, frame % 4, 1.0),
        IconState::Off => wifi(&mut c, 0, FAINT),
        IconState::Hotspot => hotspot(&mut c),
        IconState::NoDongle => {
            wifi(&mut c, 0, FAINT);
            slash(&mut c);
        }
        IconState::DaemonDown => {
            wifi(&mut c, 0, FAINT);
            cross(&mut c);
        }
    }
    c.rgba()
}
