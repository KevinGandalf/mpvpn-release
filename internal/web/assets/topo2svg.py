import json, math, sys
d = json.load(open(sys.argv[1]))
sx, sy = d['transform']['scale']; tx, ty = d['transform']['translate']
arcs = []
for a in d['arcs']:
    x = y = 0; pts = []
    for dx, dy in a:
        x += dx; y += dy
        pts.append((x*sx+tx, y*sy+ty))
    arcs.append(pts)
def arc(i):
    return arcs[i] if i >= 0 else list(reversed(arcs[~i]))
W = 1000.0
K = W / (2*math.pi)
def Y(lat):
    lat = max(min(lat, 89), -89)
    return 1.25*math.log(math.tan(math.pi/4 + 0.4*math.radians(lat)))
TOP, BOT = 84.0, -58.0
def proj(lon, lat):
    return ((lon+180)/360*W, (Y(TOP)-Y(lat))*K)
H = (Y(TOP)-Y(BOT))*K
out = []
geoms = d['objects']['land']['geometries']
for g in geoms:
    polys = g['arcs'] if g['type'] == 'MultiPolygon' else [g['arcs']]
    for poly in polys:
        for ring in poly:
            pts = []
            for i in ring:
                a = arc(i)
                pts.extend(a if not pts else a[1:])
            if max(p[1] for p in pts) < BOT:
                continue  # Antarctica
            # split at the antimeridian
            pieces = [[]]
            prev = None
            for lo, la in pts:
                la = max(la, BOT-2)
                if prev and abs(lo - prev[0]) > 180:
                    e1 = 180 if prev[0] > 0 else -180
                    lo2 = lo + (360 if e1 > 0 else -360)
                    t = 0 if lo2 == prev[0] else (e1 - prev[0]) / (lo2 - prev[0])
                    lae = prev[1] + t*(la - prev[1])
                    pieces[-1].append((e1, lae)); pieces.append([(-e1, lae)])
                pieces[-1].append((lo, la)); prev = (lo, la)
            if len(pieces) > 1:  # ring continues where it started: join last into first
                pieces[0] = pieces.pop() + pieces[0]
            for pc in pieces:
                s = []; last = None
                for x, y in (proj(lo, la) for lo, la in pc):
                    if last is None or abs(x-last[0]) + abs(y-last[1]) > 0.6:
                        s.append((x, y)); last = (x, y)
                if len(s) < 3:
                    continue
                out.append('M' + 'L'.join('%.1f,%.1f' % p for p in s) + 'Z')
print(json.dumps({'w': W, 'h': round(H, 1), 'top': TOP, 'bottom': BOT, 'd': ''.join(out)}))
