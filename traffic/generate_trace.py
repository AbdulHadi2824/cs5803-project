"""Synthetic motorway traffic for a two-camera average-speed section.

Each vehicle passes camera A at the section entry and camera B at the exit.
Arrivals at A are Poisson per lane (with an optional minimum headway), each
vehicle drives the section at a constant average speed, and a configurable
fraction are violators (average speed above their class limit).

Output: one CSV row per vehicle with the ground truth, plus a JSON sidecar
with every parameter, the seed and summary counts. The CSV is the *ground
truth*; rsu/capture_sim.py will later split it into per-camera views.

This module does NOT implement the violation check. ``is_violator`` is the
label the generator drew, and speeds are kept at least ``--margin-kmh`` away
from the limit so timestamp rounding cannot flip a label.

Example:
    python -m traffic.generate_trace --lanes 2 --flow 1800 --duration 600 \
        --violator-fraction 0.05 --seed 1 --out traffic/traces/demo.csv
"""

from __future__ import annotations

import argparse
import csv
import json
import math
import random
import string
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Iterator, List, Optional, Sequence

CSV_FIELDS = [
    "vehicle_id",
    "plate",
    "vehicle_class",
    "limit_kmh",
    "lane_a",
    "lane_b",
    "t_a",
    "t_b",
    "speed_kmh",
    "travel_time_s",
    "is_violator",
    "passes_a",
    "passes_b",
]

# Pakistani registration prefixes used for synthetic plates (district codes and
# common province / capital prefixes). Format only; no real plates are produced
# on purpose beyond what a random string can coincide with.
PLATE_PREFIXES = ["LEA", "LEB", "LEC", "LED", "LEE", "LEF", "RIA", "RIB", "FDA",
                  "GAA", "MNA", "SGA", "BWA", "SKA"]
ICT_PREFIX = "ICT"


@dataclass
class TraceConfig:
    lanes: int = 2
    flow_veh_h_lane: float = 1800.0
    duration_s: float = 3600.0
    section_km: float = 5.0
    limit_kmh: float = 120.0
    truck_fraction: float = 0.0
    truck_limit_kmh: float = 100.0
    violator_fraction: float = 0.05
    compliant_mean_frac: float = 0.90
    compliant_sd_kmh: float = 8.0
    violation_excess_mean_kmh: float = 12.0
    margin_kmh: float = 1.0
    min_speed_kmh: float = 40.0
    max_speed_kmh: float = 220.0
    min_headway_s: float = 1.0
    lane_change_prob: float = 0.1
    exit_fraction: float = 0.0
    entry_fraction: float = 0.0
    time_resolution_s: float = 0.01
    seed: Optional[int] = None

    def validate(self) -> None:
        def need(cond: bool, msg: str) -> None:
            if not cond:
                raise ValueError(msg)

        need(self.lanes >= 1, "lanes must be >= 1")
        need(self.flow_veh_h_lane > 0, "flow must be > 0")
        need(self.duration_s > 0, "duration must be > 0")
        need(self.section_km > 0, "section length must be > 0")
        need(self.time_resolution_s > 0, "time resolution must be > 0")
        for name in ("truck_fraction", "violator_fraction", "lane_change_prob",
                     "exit_fraction", "entry_fraction"):
            v = getattr(self, name)
            need(0.0 <= v <= 1.0, f"{name} must be in [0, 1]")
        need(self.exit_fraction + self.entry_fraction <= 1.0,
             "exit_fraction + entry_fraction must be <= 1")
        need(self.min_headway_s >= 0, "min headway must be >= 0")
        mean_headway = 3600.0 / self.flow_veh_h_lane
        need(self.min_headway_s < mean_headway,
             f"min headway {self.min_headway_s}s must be below the mean headway "
             f"{mean_headway:.3f}s implied by the flow")
        need(self.margin_kmh > 0, "margin must be > 0")
        need(self.compliant_sd_kmh >= 0, "compliant sd must be >= 0")
        need(self.violation_excess_mean_kmh > 0, "violation excess mean must be > 0")
        for lim in (self.limit_kmh, self.truck_limit_kmh):
            need(self.min_speed_kmh < lim - self.margin_kmh,
                 "min speed must be below every limit minus the margin")
            need(lim + self.margin_kmh < self.max_speed_kmh,
                 "max speed must be above every limit plus the margin")
        # Rounding safety: the smallest travel-time gap between a compliant and a
        # violating vehicle must exceed the timestamp resolution.
        for lim in (self.limit_kmh, self.truck_limit_kmh):
            gap = _travel_time(self.section_km, lim - self.margin_kmh) - \
                _travel_time(self.section_km, lim + self.margin_kmh)
            need(gap > 2 * self.time_resolution_s,
                 f"margin too small for resolution at limit {lim} km/h "
                 f"(gap {gap:.4f}s)")


@dataclass
class Vehicle:
    vehicle_id: int
    plate: str
    vehicle_class: str
    limit_kmh: float
    lane_a: int
    lane_b: int
    t_a: Optional[float]
    t_b: Optional[float]
    speed_kmh: float
    travel_time_s: Optional[float]
    is_violator: bool
    passes_a: bool = field(default=True)
    passes_b: bool = field(default=True)


def _travel_time(section_km: float, speed_kmh: float) -> float:
    return section_km / speed_kmh * 3600.0


def _quantize(t: float, res: float) -> float:
    # Round to the camera clock resolution; keep a clean decimal representation.
    digits = max(0, -int(math.floor(math.log10(res)))) if res < 1 else 0
    return round(round(t / res) * res, digits + 2)


def poisson_arrivals(rng: random.Random, rate_per_s: float, duration_s: float,
                     min_headway_s: float) -> Iterator[float]:
    """Arrival times on one lane: shifted-exponential headways.

    Headway = min_headway + Exp(mean = 1/rate - min_headway), so the long-run
    flow equals ``rate_per_s`` and no two vehicles in a lane are closer than
    ``min_headway_s``. With min_headway 0 this is a plain Poisson process.
    """
    mean_extra = 1.0 / rate_per_s - min_headway_s
    t = rng.expovariate(1.0 / mean_extra) if mean_extra > 0 else 0.0
    while t < duration_s:
        yield t
        t += min_headway_s + rng.expovariate(1.0 / mean_extra)


class PlateFactory:
    """Unique synthetic Pakistani-format plates, e.g. LEA-1234, ICT-AB-123."""

    def __init__(self, rng: random.Random):
        self.rng = rng
        self.used: set = set()

    def _one(self) -> str:
        r = self.rng
        if r.random() < 0.2:
            letters = "".join(r.choice(string.ascii_uppercase) for _ in range(2))
            return f"{ICT_PREFIX}-{letters}-{r.randint(100, 999)}"
        return f"{r.choice(PLATE_PREFIXES)}-{r.randint(1000, 9999)}"

    def new(self) -> str:
        for _ in range(1000):
            p = self._one()
            if p not in self.used:
                self.used.add(p)
                return p
        raise RuntimeError("plate space exhausted; trace too large")


def _draw_speed(rng: random.Random, cfg: TraceConfig, limit: float,
                violator: bool) -> float:
    if violator:
        lo = limit + cfg.margin_kmh
        v = lo + rng.expovariate(1.0 / cfg.violation_excess_mean_kmh)
        return min(v, cfg.max_speed_kmh)
    hi = limit - cfg.margin_kmh
    mean = cfg.compliant_mean_frac * limit
    for _ in range(1000):  # truncated normal by rejection
        v = rng.gauss(mean, cfg.compliant_sd_kmh)
        if cfg.min_speed_kmh <= v <= hi:
            return v
    return min(max(mean, cfg.min_speed_kmh), hi)


def generate(cfg: TraceConfig) -> List[Vehicle]:
    """Return vehicles sorted by their first camera timestamp."""
    cfg.validate()
    rng = random.Random(cfg.seed)
    plates = PlateFactory(rng)
    rate = cfg.flow_veh_h_lane / 3600.0

    arrivals = []  # (t_entry, lane)
    for lane in range(1, cfg.lanes + 1):
        arrivals.extend((t, lane) for t in
                        poisson_arrivals(rng, rate, cfg.duration_s, cfg.min_headway_s))
    arrivals.sort()

    vehicles: List[Vehicle] = []
    for vid, (t_entry, lane_a) in enumerate(arrivals):
        is_truck = rng.random() < cfg.truck_fraction
        vclass = "truck" if is_truck else "car"
        limit = cfg.truck_limit_kmh if is_truck else cfg.limit_kmh
        violator = rng.random() < cfg.violator_fraction
        speed = _draw_speed(rng, cfg, limit, violator)
        tt = _travel_time(cfg.section_km, speed)

        lane_b = lane_a
        if cfg.lanes > 1 and rng.random() < cfg.lane_change_prob:
            lane_b = rng.choice([l for l in range(1, cfg.lanes + 1) if l != lane_a])

        u = rng.random()
        passes_a, passes_b = True, True
        if u < cfg.exit_fraction:
            passes_b = False            # leaves at a junction inside the section
        elif u < cfg.exit_fraction + cfg.entry_fraction:
            passes_a = False            # joins inside the section

        t_a = _quantize(t_entry, cfg.time_resolution_s)
        t_b = _quantize(t_entry + tt, cfg.time_resolution_s)
        both = passes_a and passes_b
        vehicles.append(Vehicle(
            vehicle_id=vid,
            plate=plates.new(),
            vehicle_class=vclass,
            limit_kmh=limit,
            lane_a=lane_a if passes_a else 0,
            lane_b=lane_b if passes_b else 0,
            t_a=t_a if passes_a else None,
            t_b=t_b if passes_b else None,
            speed_kmh=round(speed, 3),
            travel_time_s=round(t_b - t_a, 6) if both else None,
            # Only a vehicle seen by both cameras can be a section violator.
            is_violator=violator and both,
            passes_a=passes_a,
            passes_b=passes_b,
        ))
    return vehicles


def summarize(vehicles: Sequence[Vehicle], cfg: TraceConfig) -> dict:
    both = [v for v in vehicles if v.passes_a and v.passes_b]
    viol = sum(v.is_violator for v in vehicles)
    return {
        "vehicles": len(vehicles),
        "seen_by_both": len(both),
        "only_a": sum(v.passes_a and not v.passes_b for v in vehicles),
        "only_b": sum(v.passes_b and not v.passes_a for v in vehicles),
        "violators": viol,
        "violator_fraction_observed": round(viol / len(both), 5) if both else 0.0,
        "trucks": sum(v.vehicle_class == "truck" for v in vehicles),
        "flow_veh_h_observed": round(len(vehicles) / cfg.duration_s * 3600.0, 1),
        "threshold_travel_time_s": {
            "car": round(_travel_time(cfg.section_km, cfg.limit_kmh), 4),
            "truck": round(_travel_time(cfg.section_km, cfg.truck_limit_kmh), 4),
        },
    }


def write_csv(vehicles: Sequence[Vehicle], path: Path) -> None:
    with path.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=CSV_FIELDS)
        w.writeheader()
        for v in vehicles:
            row = asdict(v)
            for k in ("t_a", "t_b", "travel_time_s"):
                if row[k] is None:
                    row[k] = ""
            for k in ("is_violator", "passes_a", "passes_b"):
                row[k] = int(row[k])
            w.writerow(row)


def build_parser() -> argparse.ArgumentParser:
    d = TraceConfig()
    p = argparse.ArgumentParser(
        prog="python -m traffic.generate_trace",
        description="Generate a synthetic two-camera section-control traffic trace.",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter)
    g = p.add_argument_group("road and traffic")
    g.add_argument("--lanes", type=int, default=d.lanes, help="lanes per direction")
    g.add_argument("--flow", type=float, default=d.flow_veh_h_lane,
                   help="mean flow per lane, vehicles/hour")
    g.add_argument("--duration", type=float, default=d.duration_s,
                   help="length of the arrival window at camera A, seconds")
    g.add_argument("--section-km", type=float, default=d.section_km,
                   help="distance between camera A and camera B, km")
    g.add_argument("--min-headway", type=float, default=d.min_headway_s,
                   help="minimum time gap between vehicles in one lane, s (0 = pure Poisson)")
    g.add_argument("--lane-change-prob", type=float, default=d.lane_change_prob,
                   help="probability a vehicle is in a different lane at camera B")
    g.add_argument("--exit-fraction", type=float, default=d.exit_fraction,
                   help="fraction seen only at A (leave inside the section)")
    g.add_argument("--entry-fraction", type=float, default=d.entry_fraction,
                   help="fraction seen only at B (join inside the section)")

    g = p.add_argument_group("limits and speeds")
    g.add_argument("--limit-kmh", type=float, default=d.limit_kmh, help="car speed limit")
    g.add_argument("--truck-fraction", type=float, default=d.truck_fraction,
                   help="fraction of vehicles that are trucks")
    g.add_argument("--truck-limit-kmh", type=float, default=d.truck_limit_kmh,
                   help="truck speed limit")
    g.add_argument("--violator-fraction", type=float, default=d.violator_fraction,
                   help="probability a vehicle exceeds its limit")
    g.add_argument("--compliant-mean-frac", type=float, default=d.compliant_mean_frac,
                   help="mean compliant speed as a fraction of the limit")
    g.add_argument("--compliant-sd", type=float, default=d.compliant_sd_kmh,
                   help="std dev of compliant speeds, km/h")
    g.add_argument("--excess-mean", type=float, default=d.violation_excess_mean_kmh,
                   help="mean speed above the limit for violators, km/h (exponential)")
    g.add_argument("--margin-kmh", type=float, default=d.margin_kmh,
                   help="no speeds within this distance of a limit")
    g.add_argument("--min-speed", type=float, default=d.min_speed_kmh, help="km/h")
    g.add_argument("--max-speed", type=float, default=d.max_speed_kmh, help="km/h")

    g = p.add_argument_group("output")
    g.add_argument("--time-resolution", type=float, default=d.time_resolution_s,
                   help="camera timestamp resolution, s")
    g.add_argument("--seed", type=int, default=None, help="RNG seed (recorded in metadata)")
    g.add_argument("--out", type=Path, default=Path("traffic/traces/trace.csv"),
                   help="CSV path; metadata goes to <stem>.meta.json alongside")
    g.add_argument("--quiet", action="store_true", help="do not print the summary")
    return p


def config_from_args(a: argparse.Namespace) -> TraceConfig:
    seed = a.seed if a.seed is not None else random.SystemRandom().randrange(2**32)
    return TraceConfig(
        lanes=a.lanes, flow_veh_h_lane=a.flow, duration_s=a.duration,
        section_km=a.section_km, limit_kmh=a.limit_kmh,
        truck_fraction=a.truck_fraction, truck_limit_kmh=a.truck_limit_kmh,
        violator_fraction=a.violator_fraction,
        compliant_mean_frac=a.compliant_mean_frac, compliant_sd_kmh=a.compliant_sd,
        violation_excess_mean_kmh=a.excess_mean, margin_kmh=a.margin_kmh,
        min_speed_kmh=a.min_speed, max_speed_kmh=a.max_speed,
        min_headway_s=a.min_headway, lane_change_prob=a.lane_change_prob,
        exit_fraction=a.exit_fraction, entry_fraction=a.entry_fraction,
        time_resolution_s=a.time_resolution, seed=seed)


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    cfg = config_from_args(args)
    try:
        vehicles = generate(cfg)
    except ValueError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    args.out.parent.mkdir(parents=True, exist_ok=True)
    write_csv(vehicles, args.out)
    meta = {"generator": "traffic/generate_trace.py", "config": asdict(cfg),
            "summary": summarize(vehicles, cfg), "csv": args.out.name}
    meta_path = args.out.with_suffix(".meta.json")
    meta_path.write_text(json.dumps(meta, indent=2), encoding="utf-8")
    if not args.quiet:
        print(json.dumps(meta["summary"], indent=2))
        print(f"wrote {args.out} and {meta_path} (seed {cfg.seed})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
