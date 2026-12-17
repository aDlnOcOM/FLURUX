// FLURUX route illustration. A small software rasterizer for the six coaxial rotors.
// No GPU context or drawing on Tk's window. All buffers are reused on the GUI thread.
#include <algorithm>
#include <array>
#include <cmath>
#include <cstdint>

namespace {
constexpr int width = 480, height = 216, W = 2 * width, H = 2 * height, sectors = 192;
constexpr float tau = 6.28318530718f;
using Color = std::uint32_t;
struct Vec {
    float x, y, z;
    Vec operator+(Vec b) const { return {x + b.x, y + b.y, z + b.z}; }
    Vec operator-(Vec b) const { return {x - b.x, y - b.y, z - b.z}; }
    Vec operator*(float k) const { return {x * k, y * k, z * k}; }
};
float dot(Vec a, Vec b) { return a.x * b.x + a.y * b.y + a.z * b.z; }
Vec unit(Vec a) { return a * (1.f / std::sqrt(dot(a, a))); }
Vec cross(Vec a, Vec b) {
    return {a.y * b.z - a.z * b.y, a.z * b.x - a.x * b.z, a.x * b.y - a.y * b.x};
}
float square(float x) { return x * x; }
float fourth(float x) { return square(square(x)); }
struct Plane {
    Vec axis, u, v;
    explicit Plane(Vec a) : axis(unit(a)), u(unit({axis.y, -axis.x, 0})), v(cross(axis, u)) {}
    Vec radial(float angle) const { return u * std::cos(angle) + v * std::sin(angle); }
};
struct Rotor {
    float center, outer, inner, thickness, speed;
    bool gold, ribbed;
};
constexpr Rotor parts[] = {
    {-202, 104, 78, 9, .28f, false, true},  {-152, 105, 88, 6, -.46f, true, false},
    {-68, 114, 70, 40, -.21f, false, true}, {2, 108, 88, 8, .38f, true, false},
    {90, 126, 84, 36, .24f, false, true},   {144, 115, 101, 5, -.32f, false, false}};
struct Radius {
    float r, z;
};

struct Scene {
    // Fixed 2x2 sample grid. Positive projected z points towards the camera.
    std::array<Color, W * H> color{};
    std::array<float, W * H> depth{};
    std::array<float, sectors> cs{}, sn{};
    Scene() {
        for (int i = 0; i < sectors; ++i) {
            float angle = i * tau / sectors;
            cs[i] = std::cos(angle);
            sn[i] = std::sin(angle);
        }
    }
    float zoom = 1.f;
    Vec project(Vec p) const {
        const float s = 1800.f / (1800.f - p.z);
        return {W * .52f + p.x * s * zoom, H * .5f + p.y * s * zoom, p.z * s};
    }
    void trace(Vec a, Vec b, Color ink) {
        float dx = b.x - a.x, dy = b.y - a.y;
        int n = 1 + int(std::max(std::abs(dx), std::abs(dy)));
        for (int k = 0; k <= n; ++k) {
            int x = int(a.x + dx * k / n), y = int(a.y + dy * k / n);
            if (unsigned(x) < W && unsigned(y) < H)
                color[y * W + x] = ink;
        }
    }
    void mark(Vec p, int r, Color ink) {
        trace(p - Vec{float(r), 0, 0}, p + Vec{float(r), 0, 0}, ink);
        trace(p - Vec{0, float(r), 0}, p + Vec{0, float(r), 0}, ink);
    }
    void guide(const Plane &frame, float z, float r, Color ink) {
        Vec center = frame.axis * z;
        Vec previous = project(center + frame.u * r);
        for (int i = 2; i <= sectors; i += 2) {
            Vec next = project(center + (frame.u * cs[i % sectors] + frame.v * sn[i % sectors]) * r);
            trace(previous, next, ink);
            previous = next;
        }
    }
    // Clip a triangle against the scanlines. The z gradient is constant in screen space.
    void triangle(Vec a, Vec b, Vec c, Color ink) {
        float area = (b.x - a.x) * (c.y - a.y) - (b.y - a.y) * (c.x - a.x);
        if (area <= .001f)
            return;
        const float dzdx = ((b.z - a.z) * (c.y - a.y) - (b.y - a.y) * (c.z - a.z)) / area;
        const float dzdy = ((b.x - a.x) * (c.z - a.z) - (b.z - a.z) * (c.x - a.x)) / area;
        if (a.y > b.y)
            std::swap(a, b);
        if (a.y > c.y)
            std::swap(a, c);
        if (b.y > c.y)
            std::swap(b, c);
        const float slope = (c.x - a.x) / (c.y - a.y);
        auto half = [&](Vec p, Vec q) {
            int y0 = std::max(0, int(p.y + .5f)), y1 = std::min(H, int(q.y + .5f));
            if (y0 >= y1)
                return;
            float other = (q.x - p.x) / (q.y - p.y);
            for (int y = y0; y < y1; ++y) {
                float off = y + .5f - a.y;
                float x0 = a.x + off * slope, x1 = p.x + (y + .5f - p.y) * other;
                if (x0 > x1)
                    std::swap(x0, x1);
                int first = std::max(0, int(x0 + .5f)), last = std::min(W, int(x1 + .5f));
                float z = a.z + off * dzdy + (first + .5f - a.x) * dzdx;
                for (int x = first; x < last; ++x, z += dzdx) {
                    int index = y * W + x;
                    if (z > depth[index]) {
                        depth[index] = z;
                        color[index] = ink;
                    }
                }
            }
        };
        half(a, b);
        half(b, c);
    }
    static Color metal(float light, bool gold) {
        auto channel = [](float c) { return Color(std::clamp(c, 18.f, 250.f)); };
        return gold ? (channel(242 * light) << 16) | (channel(194 * light) << 8) | channel(91 * light)
                    : (channel(212 * light) << 16) | (channel(216 * light) << 8) | channel(218 * light);
    }
    void rotor(const Plane &frame, int id, float time, float activity) {
        auto part = parts[id];
        float phase = time * .78f + id * 1.35f;
        float wave = std::sin(phase), sway = std::cos(phase * .87f);
        Vec center = frame.axis * (part.center * (1 + activity * .075f) + (6 + activity * 4) * wave) +
                     frame.u * (sway * 3) + frame.v * (wave * 3);
        Plane local(frame.axis + frame.u * (wave * .048f) + frame.v * (sway * .055f));
        float angle = time * part.speed + id * .21f;
        Vec u = local.radial(angle), v = cross(local.axis, u);
        float ro = part.outer, ri = part.inner, t = part.thickness * .5f,
              bevel = std::min(t * .72f, 4.f);
        Radius profile[] = {{ri + 3, -t}, {ro - 5, -t}, {ro, -t + bevel}, {ro, t - bevel},
                            {ro - 5, t},  {ri + 3, t},  {ri, t - bevel},  {ri, -t + bevel}};
        Vec normals[8]{};
        for (int j = 0; j < 8; ++j) {
            Radius a = profile[j], b = profile[(j + 1) % 8];
            normals[j] = unit({b.z - a.z, a.r - b.r, 0});
        }
        std::array<Vec, 8> prev{}, next{};
        Vec last = u;
        for (int i = 0; i <= sectors; ++i) {
            Vec radial = u * cs[i % sectors] + v * sn[i % sectors];
            for (int j = 0; j < 8; ++j)
                next[j] = project(center + radial * profile[j].r + local.axis * profile[j].z);
            if (i) {
                Vec mid = (last + radial) * .5f;
                // Reflections stay in world space. Grooves and polished strips travel with the metal.
                float stripe = fourth(dot(mid, frame.u * .86f + frame.v * .51f));
                float strip = fourth(fourth(dot(mid, frame.u * .23f - frame.v * .973f)));
                float glint = fourth(fourth(cs[i % sectors]));
                for (int j = 0; j < 8; ++j) {
                    Vec normal = mid * normals[j].x + local.axis * normals[j].y;
                    if (dot(normal, Vec{0, 0, 1800} - center - mid * profile[j].r) <= 0)
                        continue;
                    float key = std::max(0.f, dot(normal, {-0.35f, -0.70f, 0.62f}));
                    float gloss = fourth(fourth(dot(normal, {.18f, -.43f, .88f})));
                    float lum =
                        .245f + .40f * key + .38f * stripe + .28f * strip + .50f * gloss + .17f * glint;
                    if (j % 2)
                        lum += .27f;
                    if (j == 6)
                        lum *= .81f;
                    if (j == 4)
                        lum *= .68f + .52f * stripe + .31f * strip;
                    if (part.ribbed && j >= 1 && j <= 4) {
                        if (i % 4 == 0)
                            lum *= .37f;
                        if (i % 4 == 1)
                            lum *= 1.14f;
                    }
                    if (part.gold)
                        lum += activity * .12f;
                    Color ink = metal(lum, part.gold);
                    int k = (j + 1) % 8;
                    triangle(prev[j], next[j], next[k], ink);
                    triangle(prev[j], next[k], prev[k], ink);
                }
            }
            prev = next;
            last = radial;
        }
    }
    void render(unsigned char *out, float time, float activity) {
        color.fill(0x161718);
        depth.fill(-10000.f);
        for (int y = 12; y < H; y += 36)
            for (int x = 24; x < W - 18; x += 36)
                color[y * W + x] = 0x5d594e;
        mark({88, 69, 0}, 6, 0x787160);
        mark({W - 88.f, H - 64.f, 0}, 6, 0x787160);
        Plane frame(
            {.78f, -.19f + .067f * std::sin(time * .72f), .595f + .125f * std::sin(time * .53f)});
        for (float z : {-307.f, -185.f, -123.f, 204.f, 268.f})
            guide(frame, z, 110, 0x454236);
        guide(frame, 228, 102, 0x8c794f);
        guide(frame, 252, 102, 0x645633);
        trace(project(frame.axis * (-445)), project(frame.axis * 400), 0x907337);
        for (float t : {0.f, 1.75f, 3.48f, 4.5f}) {
            Vec v = frame.radial(t) * 106;
            trace(project(v - frame.axis * 301), project(v + frame.axis * 260), 0x36342e);
        }
        for (float z : {-322.f, 281.f})
            mark(project(frame.axis * z), 8, 0xefcb83);
        for (int id = 0; id < 6; ++id)
            rotor(frame, id, time, activity);
        for (int y = 0; y < H; y += 2) {
            for (int x = 0; x < W; x += 2) {
                const Color *p = &color[y * W + x];
                // Average red and blue in parallel. Two guard bits prevent inter-channel carry.
                constexpr unsigned rb = 0xff00ff;
                const unsigned pair =
                    (p[0] & rb) + (p[1] & rb) + (p[W] & rb) + (p[W + 1] & rb) + 0x20002;
                const unsigned green =
                    (p[0] & 0xff00) + (p[1] & 0xff00) + (p[W] & 0xff00) + (p[W + 1] & 0xff00) + 0x200;
                *out++ = static_cast<unsigned char>(pair >> 18);
                *out++ = static_cast<unsigned char>(green >> 10);
                *out++ = static_cast<unsigned char>(pair >> 2);
            }
        }
    }
};
} // namespace

extern "C" __declspec(dllexport) int __cdecl draw_route_v1(unsigned char *out, unsigned bytes,
                                                           float seconds, float activity, float scale) {
    if (!out || bytes != width * height * 3 || !std::isfinite(seconds) || !std::isfinite(activity) ||
        seconds < 0 || seconds > 1000000 || activity < 0 || activity > 1 || !std::isfinite(scale) ||
        scale < .25f || scale > 1.f)
        return 0;
    static Scene scene;
    scene.zoom = 1.15f * scale;
    scene.render(out, seconds, activity);
    return 1;
}
