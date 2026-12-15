# Attribution and scope of rights

## Event sources

The following sources are credited under the [Creative Commons Attribution 4.0 International license](https://creativecommons.org/licenses/by/4.0/) recorded for both v1 datasets. Preserve these credits, source links, license link and notices of changes when reusing their derived data.

* S. Winterberger, D. An, M. Biallas and A. Paice. [Smart Home environment data across 4 European countries](https://zenodo.org/records/14243471), v1, Zenodo, 2024. [DOI 10.5281/zenodo.14243471](https://doi.org/10.5281/zenodo.14243471).
* D. Cook. [CASAS Smart Home dataset (raw) — free living, motion, door, activity labels](https://zenodo.org/records/16343844), v1, Zenodo, 2025. [DOI 10.5281/zenodo.16343844](https://doi.org/10.5281/zenodo.16343844). Data collection contributors include A. Crandall, B. Thomas and M. Schmitter-Edgecombe. See also Cook et al., [CASAS: A smart home in a box](https://doi.org/10.1109/MC.2012.328), 2013.

Changes include filtering, sorting, mapping timestamps to relative slots, regrouping on six grids, selecting windows, simulating policies, pooling over clusters, coarsening loss counts, weighting and resampling. [DATA.md](DATA.md) describes the derived matrices and the aggregate controls in `reference`. The original archives are omitted. No endorsement by the data creators is implied.

## Model and implementation credits

The algorithms here are local implementations of the manuscript's adaptations. The numerical comparisons do not run the cited systems.

* A. Sabzi, R. Vora, S. Goswami, M. Seltzer, M. Lécuyer and A. Mehta, [NetShaper](https://www.usenix.org/conference/usenixsecurity24/presentation/sabzi), USENIX Security 2024. Byte-model specification from [AE_v2.0, simulator](https://github.com/ubc-systopia/netshaper/tree/9355a95500be8e3092079b2e6cc62f132711f665/simulator), commit `9355a95500be8e3092079b2e6cc62f132711f665`. The five external file hashes in `reference/netshaper.sha256` are relative to that simulator directory. No upstream code or stored byte stream is bundled. The separate binary Queue rule in III operates on whole slots.
* Common tokens follow [Wang et al.](https://doi.org/10.1145/1455770.1455812). Cyclic scheduling draws on [Gamgam et al.](https://doi.org/10.1109/CISS59072.2024.10480158) and [Liyanaarachchi et al.](https://doi.org/10.1109/TIT.2025.3548017). The update comparison adapts Sathyavageeswaran et al. [2022](https://doi.org/10.1109/ISIT50566.2022.9834673) and [2025](https://doi.org/10.48550/arXiv.2512.13439).
* Fixed rate adapts [Feghhi et al.](https://doi.org/10.1109/ISCC.2016.7543868) and [Meier et al.](https://doi.org/10.14722/ndss.2022.24056). Capped NED adapts [Möllers](https://doi.org/10.2478/popets-2020-0078). Binary DPS adapts [Xiong et al.](https://doi.org/10.1109/TNET.2021.3140174).

The data attribution applies to the event sources. No software or documentation license is granted by this notice. The authors or rights holders must designate terms for redistribution of their own material. Python and NumPy are external dependencies. Their source and binaries are omitted.
