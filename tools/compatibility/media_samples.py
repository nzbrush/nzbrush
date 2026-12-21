"""Synthetic releases for the offline title differential. No customer data."""

# Vary the script, punctuation, tags, numbering, separators and extension
# independently. Keep ambiguous examples outside the Cartesian product.
TITLES = (
    "City.of.Lanterns", "Amber Sky", "Old_Town", "Kometenpfad", "La.Traversée",
    "Río.Abierto", "Sotto.le.Stelle", "Noite.Azul", "Zilveren.Maan", "Лунный.Свет",
    "白夜之城", "星の旅人", "푸른.강", "สายลม", "星河.Star.River", "München.Nord",
)
SUFFIXES = (
    ".S01E01.Pilot.720p.HDTV.x264.mkv",
    ".S00E03.Special.480p.DVD.avi",
    " - S03E11 - Arrival [1080p].mkv",
    ".s06e09.PROPER.2160p.UHD.BluRay.HDR10+.HEVC-GRP.mkv",
    "_S04E28_1080p_WEB-DL_DDP5.1_H.264.mkv",
    ".S01E123.1080p.AAC2.0.mkv",
    ".S2E4.Finale.mp4",
    ".3x12.720p.HDTV.x265.mkv",
    ".12x03.1080p.WEBRip.AAC.mkv",
    ".Season.3.Episode.4.Return.720p.mkv",
    ".S03.Complete.1080p.WEB-DL",
    ".Season.2.Complete.MULTi.1080p",
    ".S09.2160p.AMZN.WEB-DL.DV.H.265",
    ".2024.02.29.Live.720p.mkv",
    ".2020-10-12.1080p.HDTV.mkv",
    ".2019.12.31.Year.End.Special.mkv",
    ".1984.REMASTERED.1080p.BluRay.DTS-HD.MA.5.1.mkv",
    ".1999.DIRECTORS.CUT.720p.BluRay.x264.mkv",
    ".2013.EXTENDED.Edition.1080p.BluRay.mkv",
    " (2003) [1080p] [BluRay].mp4",
    ".2023.2160p.UHD.Remux.HEVC.TrueHD.Atmos.7.1.mkv",
    ".2016.1080p.WEB-DL.DUAL.AUDIO.EN.FR.SUBBED.mkv",
    ".2022.2160p.DV.HDR10.WEB-DL.DDP5.1.Atmos.mkv",
    ".1978.1080p.Criterion.Collection.BluRay.mkv",
    ".2021.MULTi.1080p.NF.WEB-DL.x265-GRP.mkv",
    ".2009.720p.BluRay.CD1.avi",
)
EDGE_CASES = (
    "Sector.12.2004.REPACK.1080p.mkv", "The.99.S01E05.720p.mkv",
    "Timeline.1998.2022.1080p.BluRay.mkv", "Moon.Station.2001.S01E02.mkv",
    "The.Last.Winter.S01E01E02.1080p.mkv", "The.Last.Winter.S02E07-E09.720p.mkv",
    "North.S01E01-03.WEB-DL.mkv", "North.S01E01.S01E02.HDTV.mkv",
    "海岸線.S02E01E02.1080p.mkv", "Silver.Lake.S01E02.OVA.720p.mkv",
    "銀河.S00E01.SP.1080p.mkv", "Orbit.Season.1.Episode.11.OVA.mkv",
    "[Team] Midnight Flight - 012 [1080p][A1B2C3D4].mkv",
    "[Team] 青い森 - 04 [720p].mkv", "Night.Flight.Episode.12.1080p.mkv",
    "Moonlight.OVA.01.720p.mkv", "La.Rivière.S02.E04.VOSTFR.mkv",
    "Pacific.S1.E2.1080p.mkv", "Delta.S01E03.2021.2160p.mkv",
    "Studio.23.1999.EXTENDED.2020.REMASTERED.1080p.mkv",
    "日落.S01E05.国粤双语.简繁字幕.2160p.mkv", "바람.S01E03.한글자막.1080p.mkv",
    "Orchard.2024.01.09.WEB-DL.mkv", "Tempest.2015.12.25.Christmas.Special.mkv",
)


def expanded_titles():
    return [title + suffix for title in TITLES for suffix in SUFFIXES] + list(EDGE_CASES)


def documented_difference(name, reference, actual):
    """Only exempt the exact title policy, never changed episodes, dates or types."""
    if name.removeprefix("星河.Star.River") in SUFFIXES and name.startswith("星河.Star.River"):
        return (reference[1] == "Star River" and actual ==
                [reference[0], "星河 Star River", *reference[2:]])
    # Keep the series year to distinguish remakes; retain the first film year
    # rather than treating a later remaster date as the original release date.
    policies = {
        "Moon.Station.2001.S01E02.mkv":
            (["episode", "Moon Station", 1, 2], ["episode", "Moon Station 2001", 1, 2]),
        "Timeline.1998.2022.1080p.BluRay.mkv":
            (["movie", "Timeline 1998", "2022"], ["movie", "Timeline", "1998"]),
        "Studio.23.1999.EXTENDED.2020.REMASTERED.1080p.mkv":
            (["movie", "Studio 23 1999", "2020"], ["movie", "Studio 23", "1999"]),
    }
    return policies.get(name) == (reference, actual)
