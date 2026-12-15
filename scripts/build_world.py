"""Regenerate admin/world.json from Natural Earth 1:110m countries and IANA zone.tab (public domain)."""
import json
from pathlib import Path
import re
import sys


def project(lon, lat):
    return round(500 + lon * 2.7), round(238 - lat * 2.7)


def outline(ring):
    points = []
    for lon, lat in ring[:-1]:
        point = project(lon, lat)
        if not points or point != points[-1]:
            points.append(point)
    return "M" + " ".join(f"{x},{y}" for x, y in points) + "Z" if len(points) > 2 else ""


def degrees(value):
    deg, minutes, seconds = re.fullmatch(r"([+-]\d{2,3})(\d\d)(\d\d)?", value).groups()
    fraction = int(minutes) / 60 + int(seconds or 0) / 3600
    return int(deg) + (-fraction if deg.startswith("-") else fraction)


def build(countries, zones):
    world = {}
    for item in json.loads(countries.read_text(encoding="utf-8"))["features"]:
        props, geometry = item["properties"], item["geometry"]
        code = props["ISO_A2_EH"]
        if code == "AQ":
            continue  # The view ends just south of Cape Horn.
        polygons = geometry["coordinates"]
        if geometry["type"] == "Polygon":
            polygons = [polygons]
        paths = "".join(outline(ring) for poly in polygons for ring in poly)
        if code == "-99":
            code = "_" + props["ADM0_A3"]  # Background only. Do not assign an ISO code.
        world[code] = [props["NAME_KO"] or props["NAME_EN"], *project(props["LABEL_X"], props["LABEL_Y"]), paths]
    # Smaller territories have no polygon at this scale. Use a representative point only.
    for line in zones.read_text(encoding="utf-8").splitlines():
        if not line or line.startswith("#"):
            continue
        code, coords, *_ = line.split("\t")
        if code not in world and code != "AQ":
            lat, lon = re.findall(r"[+-]\d+", coords)
            world[code] = ["", *project(degrees(lon), degrees(lat)), ""]
    return world


if __name__ == "__main__":
    data = build(Path(sys.argv[1]), Path(sys.argv[2]))
    print("{\n" + ",\n".join(f'  "{k}": {json.dumps(v, ensure_ascii=False)}' for k, v in sorted(data.items())) + "\n}")
