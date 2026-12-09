# Open Access Journals in DOAJ

Dashboard repository for exploring journal-level records from the DOAJ public data dump (CSV), refreshed hourly.

## What this repository is

This project builds and publishes a public dashboard that helps users discover and analyze DOAJ journal metadata with:

- summary KPIs (journals, countries, articles, languages, no APC),
- interactive filters,
- charts (countries, subjects, licenses, peer-review, timeline, APC insights),
- map visualization by publisher country,
- paginated journal table with search and sorting.

The dashboard is designed for GitHub Pages and uses static JSON files generated from the DOAJ CSV dump.

## Data source

- Source: DOAJ public CSV dump  
  `https://doaj.org/csv`
- Data update cadence: hourly (automated via GitHub Actions).
- Data license from source: CC0 (DOAJ public data dump).

## Spot-checking regional results

Use the [DOAJ admin Latin America journal search](https://doaj.org/admin/admin_site_search?source=%7B%22query%22%3A%7B%22bool%22%3A%7B%22must%22%3A%5B%7B%22term%22%3A%7B%22es_type.exact%22%3A%22journal%22%7D%7D%2C%7B%22term%22%3A%7B%22admin.in_doaj%22%3Atrue%7D%7D%2C%7B%22terms%22%3A%7B%22index.country.exact%22%3A%5B%22Argentina%22%2C%22Aruba%22%2C%22Antigua%20and%20Barbuda%22%2C%22Bahamas%2C%20The%22%2C%22Barbados%22%2C%22Belize%22%2C%22Bolivia%2C%20Plurinational%20State%20of%22%2C%22Brazil%22%2C%22Cayman%20Islands%22%2C%22Chile%22%2C%22Colombia%22%2C%22Costa%20Rica%22%2C%22Cuba%22%2C%22Dominica%22%2C%22Dominican%20Republic%22%2C%22Ecuador%22%2C%22El%20Salvador%22%2C%22Grenada%22%2C%22Guyana%22%2C%22Guatemala%22%2C%22Haiti%22%2C%22Honduras%22%2C%22Jamaica%22%2C%22Mexico%22%2C%22Nicaragua%22%2C%22Panama%22%2C%22Paraguay%22%2C%22Peru%22%2C%22Puerto%20Rico%22%2C%22St.%20Kitts%20and%20Nevis%22%2C%22St.%20Lucia%22%2C%22Suriname%22%2C%22St.%20Vincent%20and%20the%20Grenadines%22%2C%22Trinidad%20and%20Tobago%22%2C%22Turks%20and%20Caicos%20Islands%22%2C%22Uruguay%22%2C%22Venezuela%2C%20Bolivarian%20Republic%20of%22%2C%22British%20Virgin%20Islands%22%2C%22Virgin%20Islands%20(U.S.)%22%2C%22Saint%20Maarten%20(Dutch%20part)%22%5D%7D%7D%5D%7D%7D%2C%22size%22%3A25%2C%22sort%22%3A%5B%7B%22created_date%22%3A%7B%22order%22%3A%22desc%22%7D%7D%5D%2C%22track_total_hits%22%3Atrue%7D) to compare current DOAJ admin results with the dashboard. The query filters for journal records currently in DOAJ, limits results to the listed Latin America countries, sorts by creation date (newest first), and tracks the full hit count.

Use the [DOAJ admin African journals search](https://doaj.org/admin/admin_site_search?source=%7B%22query%22%3A%7B%22bool%22%3A%7B%22must%22%3A%5B%7B%22term%22%3A%7B%22es_type.exact%22%3A%22journal%22%7D%7D%2C%7B%22term%22%3A%7B%22admin.in_doaj%22%3Atrue%7D%7D%2C%7B%22query_string%22%3A%7B%22query%22%3A%22%5C%22Algeria%5C%22%20OR%20%5C%22Angola%5C%22%20OR%20%5C%22Benin%5C%22%20OR%20%5C%22Botswana%5C%22%20OR%20%5C%22Burkina%20Faso%5C%22%20OR%20%5C%22Burundi%5C%22%20OR%20%5C%22Cabo%20Verde%5C%22%20OR%20%5C%22Cameroon%5C%22%20OR%20%5C%22Central%20African%20Republic%5C%22%20OR%20%5C%22Chad%5C%22%20OR%20%5C%22Comoros%5C%22%20OR%20%5C%22Congo%2C%20The%20Democratic%20Republic%20of%20the%5C%22%20OR%20%5C%22Congo%2C%20Republic%20of%20the%5C%22%20OR%20%5C%22C%C3%B4te%20d%27Ivoire%5C%22%20OR%20%5C%22Djibouti%5C%22%20OR%20%5C%22Egypt%5C%22%20OR%20%5C%22Equatorial%20Guinea%5C%22%20OR%20%5C%22Eritrea%5C%22%20OR%20%5C%22Eswatini%5C%22%20OR%20%5C%22Ethiopia%5C%22%20OR%20%5C%22Gabon%5C%22%20OR%20%5C%22Gambia%5C%22%20OR%20%5C%22Ghana%5C%22%20OR%20%5C%22Guinea%5C%22%20OR%20%5C%22Guinea%5C%5C-Bissau%5C%22%20OR%20%5C%22Kenya%5C%22%20OR%20%5C%22Lesotho%5C%22%20OR%20%5C%22Liberia%5C%22%20OR%20%5C%22Libya%5C%22%20OR%20%5C%22Madagascar%5C%22%20OR%20%5C%22Malawi%5C%22%20OR%20%5C%22Mali%5C%22%20OR%20%5C%22Mauritania%5C%22%20OR%20%5C%22Mauritius%5C%22%20OR%20%5C%22Morocco%5C%22%20OR%20%5C%22Mozambique%5C%22%20OR%20%5C%22Namibia%5C%22%20OR%20%5C%22Niger%5C%22%20OR%20%5C%22Nigeria%5C%22%20OR%20%5C%22Rwanda%5C%22%20OR%20%5C%22Sao%20Tome%20and%20Principe%5C%22%20OR%20%5C%22Senegal%5C%22%20OR%20%5C%22Seychelles%5C%22%20OR%20%5C%22Sierra%20Leone%5C%22%20OR%20%5C%22Somalia%5C%22%20OR%20%5C%22South%20Africa%5C%22%20OR%20%5C%22South%20Sudan%5C%22%20OR%20%5C%22Sudan%5C%22%20OR%20%5C%22Tanzania%2C%20United%20Republic%20of%5C%22%20OR%20%5C%22Togo%5C%22%20OR%20%5C%22Tunisia%5C%22%20OR%20%5C%22Uganda%5C%22%20OR%20%5C%22Zambia%5C%22%20OR%20%5C%22Zimbabwe%5C%22%22%2C%22default_operator%22%3A%22OR%22%2C%22default_field%22%3A%22index.country.exact%22%7D%7D%5D%7D%7D%2C%22size%22%3A25%2C%22sort%22%3A%5B%7B%22created_date%22%3A%7B%22order%22%3A%22desc%22%7D%7D%5D%2C%22track_total_hits%22%3Atrue%7D) to compare current DOAJ admin results with the dashboard. It filters for journal records currently in DOAJ and the listed African countries, sorts by creation date (newest first), and tracks the full hit count.

## Repository structure

- `docs/index.html`  
  Main dashboard application (HTML/CSS/JS).
- `docs/data/journals.json`  
  Normalized journal records used by the dashboard.
- `docs/data/aggregates.json`  
  Precomputed aggregates for summary/meta use.
- `docs/data/meta.json`  
  Source and fetch metadata.
- `scripts/fetch_journals.py`  
  CSV fetch + normalization script.
- `.github/workflows/fetch-journals.yml`  
  Hourly data refresh workflow.
- `.github/workflows/deploy-pages.yml`  
  GitHub Pages deployment workflow.
- `.github/workflows/backup-repository.yml`  
  Scheduled/manual backup workflow (zip + git bundle artifact).

## How data flows

1. `fetch-journals.yml` runs hourly (and can be run manually).
2. It executes `python scripts/fetch_journals.py`.
3. Script downloads DOAJ CSV and writes:
   - `docs/data/journals.json`
   - `docs/data/aggregates.json`
   - `docs/data/meta.json`
4. If files changed, workflow commits `docs/data/*` to `main`.
5. `deploy-pages.yml` publishes `docs/` to GitHub Pages.

## How to use (for visitors)

1. Open the published dashboard page.
2. Use left-side filters and journal table controls.
3. Use APC chart controls:
   - Continent selector
   - Currency selector (EUR/USD)
4. Journal table APC column and APC chart update based on selected currency.

## How to run locally

### 1) Refresh data locally

```bash
python3 scripts/fetch_journals.py
```

Optional source override:

```bash
DOAJ_CSV_URL="https://doaj.org/csv" python3 scripts/fetch_journals.py
```

### 2) Serve the dashboard locally

From repository root:

```bash
python3 -m http.server 8000
```

Open:

`http://localhost:8000/docs/`

## How to publish/update on GitHub

### Required repository settings

- Actions:
  - Allow workflows
  - Workflow permissions: Read and write
- Pages:
  - Source: GitHub Actions

### Manual runs

- Run `Fetch DOAJ journals (hourly)` to refresh data now.
- Run `Deploy dashboard to GitHub Pages` to publish now.
- Run `Backup DOAJ repository` to generate backup artifacts now.

## Backup and recovery

The backup workflow uploads artifacts:

- snapshot zip (tracked files at current HEAD),
- full history git bundle (`.bundle`) + metadata text file.

To restore history from bundle:

```bash
git clone <bundle-file-path> restored-repo
```

## Notes

- This project currently uses the CSV source only (no DOAJ API key needed).
- Exchange rates for APC conversion are loaded live in the browser when the page opens.
  - Primary: Frankfurter API (`https://www.frankfurter.app/`)
  - Fallback: open.er-api.com (`https://open.er-api.com/`)
- If data appears stale, re-run fetch and deploy workflows, then refresh the page.

## License

This repository uses dual licensing:

- Code (`scripts/**`, `.github/workflows/**`, code in `docs/index.html`):  
  PolyForm Noncommercial 1.0.0  
  https://polyformproject.org/licenses/noncommercial/1.0.0/  
  See `LICENSE-CODE.md`

- Content/documentation (including this README and narrative UI text):  
  CC BY-NC-SA 4.0  
  https://creativecommons.org/licenses/by-nc-sa/4.0/  
  See `LICENSE-CONTENT.md`

- Source dataset in `docs/data/**` is derived from DOAJ public dump (CC0):  
  https://doaj.org/docs/public-data-dump/  
  https://creativecommons.org/publicdomain/zero/1.0/

For repository-wide details, see `LICENSE`.
