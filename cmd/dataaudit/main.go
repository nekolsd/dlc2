package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"

	router "github.com/v2fly/v2ray-core/v5/app/router/routercommon"
	"google.golang.org/protobuf/proto"
)

var (
	dataPath   = flag.String("datapath", "./data", "Path to the domain-list source directory")
	inputData  = flag.String("inputdata", "dlc.dat", "Path to a built geosite DAT file")
	configPath = flag.String("config", "./dataaudit.json", "Path to the audit configuration")
)

const (
	geoCN    = "geolocation-cn"
	geoNotCN = "geolocation-!cn"
	adsAll   = "category-ads-all"
)

var regionalCategoryPattern = regexp.MustCompile(`^category-.+-(cn|!cn)$`)

type config struct {
	AllowedDerivedCategories    []string          `json:"allowed_derived_categories"`
	MaxParentChildIntersections *int              `json:"max_parent_child_intersections"`
	CoverageExcludedLists       map[string]string `json:"coverage_excluded_lists"`
}

type inclusion struct {
	Target string
	Must   map[string]bool
	Ban    map[string]bool
	Line   int
	Raw    string
}

type rule struct {
	Type  string
	Value string
	Attrs map[string]bool
	List  string
	Line  int
}

type sourceList struct {
	Name       string
	Path       string
	Inclusions []inclusion
	Rules      []rule
}

type resolvedRule struct {
	Type  string
	Value string
	Attrs map[string]bool
}

type auditStats struct {
	SourceLists           int
	RegionalCategories    int
	ManagedRules          int
	GeoCNRules            int
	GeoNotCNRules         int
	AdsRules              int
	SemanticIntersections int
}

type issues struct {
	items []string
}

func (i *issues) add(format string, args ...any) {
	i.items = append(i.items, fmt.Sprintf(format, args...))
}

func main() {
	flag.Parse()
	stats, errs, err := run()
	if err != nil {
		fmt.Fprintf(os.Stderr, "data audit failed: %v\n", err)
		os.Exit(1)
	}
	if len(errs) != 0 {
		sort.Strings(errs)
		fmt.Fprintf(os.Stderr, "data audit found %d problem(s):\n", len(errs))
		for _, item := range errs {
			fmt.Fprintf(os.Stderr, "- %s\n", item)
		}
		os.Exit(1)
	}

	fmt.Printf(
		"data audit passed: %d source lists, %d regional categories, %d managed rules covered\n",
		stats.SourceLists,
		stats.RegionalCategories,
		stats.ManagedRules,
	)
	fmt.Printf(
		"geographic roots: %s=%d, %s=%d, exact intersections=0\n",
		geoCN,
		stats.GeoCNRules,
		geoNotCN,
		stats.GeoNotCNRules,
	)
	fmt.Printf(
		"derived ads: %s=%d; parent/child cross-root intersections=%d (informational)\n",
		adsAll,
		stats.AdsRules,
		stats.SemanticIntersections,
	)
}

func run() (auditStats, []string, error) {
	cfg, err := loadConfig(*configPath)
	if err != nil {
		return auditStats{}, nil, err
	}
	lists, virtualLists, parseIssues, err := loadSources(*dataPath)
	if err != nil {
		return auditStats{}, nil, err
	}
	resolved, err := loadDAT(*inputData)
	if err != nil {
		return auditStats{}, nil, err
	}

	allIssues := &issues{items: parseIssues}
	stats := auditStats{SourceLists: len(lists)}
	validateSourceStructure(lists, virtualLists, cfg, allIssues, &stats)
	validateResolvedData(lists, resolved, cfg, allIssues, &stats)
	return stats, allIssues.items, nil
}

func loadConfig(path string) (config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return config{}, fmt.Errorf("read audit config: %w", err)
	}
	var cfg config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return config{}, fmt.Errorf("decode audit config: %w", err)
	}
	if cfg.CoverageExcludedLists == nil {
		cfg.CoverageExcludedLists = make(map[string]string)
	}
	if cfg.MaxParentChildIntersections == nil {
		return config{}, fmt.Errorf("audit config must set max_parent_child_intersections")
	}
	if *cfg.MaxParentChildIntersections < 0 {
		return config{}, fmt.Errorf("max_parent_child_intersections must not be negative")
	}
	for index, name := range cfg.AllowedDerivedCategories {
		cfg.AllowedDerivedCategories[index] = strings.ToLower(name)
	}
	normalized := make(map[string]string, len(cfg.CoverageExcludedLists))
	for name, reason := range cfg.CoverageExcludedLists {
		normalized[strings.ToLower(name)] = reason
	}
	cfg.CoverageExcludedLists = normalized
	return cfg, nil
}

func loadSources(path string) (map[string]*sourceList, map[string]bool, []string, error) {
	lists := make(map[string]*sourceList)
	virtualLists := make(map[string]bool)
	var parseIssues []string
	err := filepath.WalkDir(path, func(currentPath string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			return nil
		}
		name := strings.ToLower(filepath.Base(currentPath))
		if _, exists := lists[name]; exists {
			return fmt.Errorf("duplicate source list name %q", name)
		}
		parsed, affiliations, lineIssues, err := parseSource(name, currentPath)
		if err != nil {
			return err
		}
		lists[name] = parsed
		for _, affiliation := range affiliations {
			virtualLists[affiliation] = true
		}
		parseIssues = append(parseIssues, lineIssues...)
		return nil
	})
	if err != nil {
		return nil, nil, nil, fmt.Errorf("load source lists: %w", err)
	}
	return lists, virtualLists, parseIssues, nil
}

func parseSource(name, path string) (*sourceList, []string, []string, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, nil, nil, err
	}
	defer file.Close()

	parsed := &sourceList{Name: name, Path: path}
	var affiliations []string
	var lineIssues []string
	scanner := bufio.NewScanner(file)
	lineNumber := 0
	for scanner.Scan() {
		lineNumber++
		line, _, _ := strings.Cut(scanner.Text(), "#")
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}

		typ, body, hasType := strings.Cut(line, ":")
		if !hasType {
			typ, body = "domain", typ
		} else {
			typ = strings.ToLower(strings.TrimSpace(typ))
		}
		fields := strings.Fields(body)
		if len(fields) == 0 {
			lineIssues = append(lineIssues, fmt.Sprintf("%s:%d has an empty rule", name, lineNumber))
			continue
		}

		if typ == "include" {
			inc := inclusion{
				Target: strings.ToLower(fields[0]),
				Must:   make(map[string]bool),
				Ban:    make(map[string]bool),
				Line:   lineNumber,
				Raw:    line,
			}
			for _, field := range fields[1:] {
				if !strings.HasPrefix(field, "@") || len(field) == 1 {
					continue
				}
				attr := strings.ToLower(field[1:])
				if strings.HasPrefix(attr, "-") {
					inc.Ban[strings.TrimPrefix(attr, "-")] = true
				} else {
					inc.Must[attr] = true
				}
			}
			parsed.Inclusions = append(parsed.Inclusions, inc)
			continue
		}

		if typ != "domain" && typ != "full" && typ != "keyword" && typ != "regexp" {
			lineIssues = append(lineIssues, fmt.Sprintf("%s:%d uses unsupported rule type %q", name, lineNumber, typ))
			continue
		}
		value := fields[0]
		if typ != "regexp" {
			value = strings.ToLower(value)
		}
		item := rule{
			Type:  typ,
			Value: value,
			Attrs: make(map[string]bool),
			List:  name,
			Line:  lineNumber,
		}
		for _, field := range fields[1:] {
			switch {
			case strings.HasPrefix(field, "@") && len(field) > 1:
				item.Attrs[strings.ToLower(field[1:])] = true
			case strings.HasPrefix(field, "&") && len(field) > 1:
				affiliations = append(affiliations, strings.ToLower(field[1:]))
			}
		}
		if item.Attrs["cn"] && item.Attrs["!cn"] {
			lineIssues = append(lineIssues, fmt.Sprintf("%s:%d carries both @cn and @!cn", name, lineNumber))
		}
		parsed.Rules = append(parsed.Rules, item)
	}
	if err := scanner.Err(); err != nil {
		return nil, nil, nil, err
	}
	return parsed, affiliations, lineIssues, nil
}

func loadDAT(path string) (map[string][]resolvedRule, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read built DAT: %w", err)
	}
	list := new(router.GeoSiteList)
	if err := proto.Unmarshal(data, list); err != nil {
		return nil, fmt.Errorf("decode built DAT: %w", err)
	}
	result := make(map[string][]resolvedRule, len(list.Entry))
	for _, site := range list.Entry {
		name := strings.ToLower(site.CountryCode)
		for _, domain := range site.Domain {
			item := resolvedRule{Value: domain.Value, Attrs: make(map[string]bool)}
			switch domain.Type {
			case router.Domain_RootDomain:
				item.Type = "domain"
			case router.Domain_Full:
				item.Type = "full"
			case router.Domain_Plain:
				item.Type = "keyword"
			case router.Domain_Regex:
				item.Type = "regexp"
			default:
				return nil, fmt.Errorf("list %q contains unknown domain type %v", name, domain.Type)
			}
			for _, attr := range domain.Attribute {
				item.Attrs[strings.ToLower(attr.Key)] = true
			}
			result[name] = append(result[name], item)
		}
	}
	return result, nil
}

func validateSourceStructure(
	lists map[string]*sourceList,
	virtualLists map[string]bool,
	cfg config,
	allIssues *issues,
	stats *auditStats,
) {
	allowedDerived := make(map[string]bool, len(cfg.AllowedDerivedCategories))
	for _, name := range cfg.AllowedDerivedCategories {
		allowedDerived[name] = true
		if lists[name] == nil {
			allIssues.add("approved derived category %q does not exist", name)
		}
	}
	for name, reason := range cfg.CoverageExcludedLists {
		if lists[name] == nil {
			allIssues.add("coverage exception %q does not name an existing list", name)
		}
		if strings.TrimSpace(reason) == "" {
			allIssues.add("coverage exception %q has no documented reason", name)
		}
	}

	for name, list := range lists {
		seenIncludes := make(map[string]int)
		if strings.HasPrefix(name, "category-") {
			if !regionalCategoryPattern.MatchString(name) && !allowedDerived[name] {
				allIssues.add("%s violates the regional category naming contract", name)
			}
			if regionalCategoryPattern.MatchString(name) {
				stats.RegionalCategories++
				validateRegionalIncludes(list, allIssues)
			}
		}
		for _, inc := range list.Inclusions {
			signature := inclusionSignature(inc)
			if firstLine, duplicate := seenIncludes[signature]; duplicate {
				allIssues.add("%s:%d duplicates include from line %d: %s", name, inc.Line, firstLine, inc.Raw)
			} else {
				seenIncludes[signature] = inc.Line
			}
			if _, exists := lists[inc.Target]; !exists && !virtualLists[inc.Target] {
				allIssues.add("%s:%d includes missing list %q", name, inc.Line, inc.Target)
			}
		}
	}

	validateGeoIncludes(lists[geoCN], "cn", allIssues)
	validateGeoIncludes(lists[geoNotCN], "!cn", allIssues)
	validateAdsSource(lists[adsAll], allIssues)
	validateCycles(lists, allIssues)
	validateCategoryReachability(lists, allIssues)
}

func validateRegionalIncludes(list *sourceList, allIssues *issues) {
	side := "!cn"
	if strings.HasSuffix(list.Name, "-cn") {
		side = "cn"
	}
	for _, item := range list.Rules {
		if side == "cn" && item.Attrs["!cn"] {
			allIssues.add("%s:%d puts an explicit @!cn rule in a -cn category", list.Name, item.Line)
		}
		if side == "!cn" && item.Attrs["cn"] {
			allIssues.add("%s:%d puts an explicit @cn rule in a -!cn category", list.Name, item.Line)
		}
	}
	for _, inc := range list.Inclusions {
		if routesToSide(side, inc.Target, inc) {
			continue
		}
		allIssues.add("%s:%d include %q has no explicit %s routing filter", list.Name, inc.Line, inc.Target, side)
	}
}

func validateGeoIncludes(list *sourceList, side string, allIssues *issues) {
	if list == nil {
		allIssues.add("required source list geolocation-%s is missing", side)
		return
	}
	for _, item := range list.Rules {
		if side == "cn" && item.Attrs["!cn"] {
			allIssues.add("%s:%d contains an explicit @!cn rule", list.Name, item.Line)
		}
		if side == "!cn" && item.Attrs["cn"] {
			allIssues.add("%s:%d contains an explicit @cn rule", list.Name, item.Line)
		}
	}
	for _, inc := range list.Inclusions {
		if routesToSide(side, inc.Target, inc) {
			continue
		}
		allIssues.add("%s:%d include %q has no explicit %s routing filter", list.Name, inc.Line, inc.Target, side)
	}
}

func routesToSide(side, target string, inc inclusion) bool {
	if side == "cn" {
		if strings.HasPrefix(target, "category-") && strings.HasSuffix(target, "-cn") {
			return true
		}
		return inc.Must["cn"] || inc.Ban["!cn"]
	}
	if strings.HasPrefix(target, "category-") && strings.HasSuffix(target, "-!cn") {
		return true
	}
	return inc.Must["!cn"] || inc.Ban["cn"]
}

func validateAdsSource(list *sourceList, allIssues *issues) {
	if list == nil {
		allIssues.add("required derived list %s is missing", adsAll)
		return
	}
	if len(list.Rules) != 0 {
		allIssues.add("%s must not contain direct rules", adsAll)
	}
	want := map[string]bool{geoCN: false, geoNotCN: false}
	if len(list.Inclusions) != len(want) {
		allIssues.add("%s must contain exactly two includes", adsAll)
	}
	for _, inc := range list.Inclusions {
		if _, expected := want[inc.Target]; !expected {
			allIssues.add("%s includes unexpected source %q", adsAll, inc.Target)
			continue
		}
		if !inc.Must["ads"] || len(inc.Must) != 1 || len(inc.Ban) != 0 {
			allIssues.add("%s include %q must use only the @ads filter", adsAll, inc.Target)
		}
		want[inc.Target] = true
	}
	for target, found := range want {
		if !found {
			allIssues.add("%s does not include %s @ads", adsAll, target)
		}
	}
}

func validateCycles(lists map[string]*sourceList, allIssues *issues) {
	state := make(map[string]uint8, len(lists))
	stack := make([]string, 0, 16)
	var visit func(string)
	visit = func(name string) {
		switch state[name] {
		case 1:
			start := slices.Index(stack, name)
			if start < 0 {
				start = 0
			}
			cycle := append(slices.Clone(stack[start:]), name)
			allIssues.add("circular include: %s", strings.Join(cycle, " -> "))
			return
		case 2:
			return
		}
		state[name] = 1
		stack = append(stack, name)
		if list := lists[name]; list != nil {
			for _, inc := range list.Inclusions {
				if lists[inc.Target] != nil {
					visit(inc.Target)
				}
			}
		}
		stack = stack[:len(stack)-1]
		state[name] = 2
	}
	for name := range lists {
		visit(name)
	}
}

func validateCategoryReachability(lists map[string]*sourceList, allIssues *issues) {
	for _, root := range []struct {
		name   string
		suffix string
	}{{geoCN, "-cn"}, {geoNotCN, "-!cn"}} {
		reachable := make(map[string]bool)
		var visit func(string)
		visit = func(name string) {
			if reachable[name] {
				return
			}
			reachable[name] = true
			if list := lists[name]; list != nil {
				for _, inc := range list.Inclusions {
					visit(inc.Target)
				}
			}
		}
		visit(root.name)
		for name, list := range lists {
			if strings.HasPrefix(name, "category-") &&
				strings.HasSuffix(name, root.suffix) &&
				!reachable[name] &&
				!isPureRegionalAlias(list, root.suffix) {
				allIssues.add("%s is not reachable from %s", name, root.name)
			}
		}
	}
}

func validateResolvedData(
	lists map[string]*sourceList,
	resolved map[string][]resolvedRule,
	cfg config,
	allIssues *issues,
	stats *auditStats,
) {
	cnRules, cnOK := resolved[geoCN]
	notCNRules, notCNOK := resolved[geoNotCN]
	if !cnOK {
		allIssues.add("built DAT does not contain %s", geoCN)
		return
	}
	if !notCNOK {
		allIssues.add("built DAT does not contain %s", geoNotCN)
		return
	}
	stats.GeoCNRules = len(cnRules)
	stats.GeoNotCNRules = len(notCNRules)

	validateResolvedSide(geoCN, cnRules, "!cn", allIssues)
	validateResolvedSide(geoNotCN, notCNRules, "cn", allIssues)
	for name, entries := range resolved {
		if strings.HasPrefix(name, "category-") && strings.HasSuffix(name, "-cn") {
			validateResolvedSide(name, entries, "!cn", allIssues)
		}
		if strings.HasPrefix(name, "category-") && strings.HasSuffix(name, "-!cn") {
			validateResolvedSide(name, entries, "cn", allIssues)
		}
	}

	cnKeys := resolvedKeySet(cnRules)
	notCNKeys := resolvedKeySet(notCNRules)
	for key := range cnKeys {
		if notCNKeys[key] {
			allIssues.add("geographic roots both contain %s", printableKey(key))
		}
	}

	validateExplicitAttributes(lists, cnRules, notCNRules, allIssues)
	validateRedundantInclusions(lists, resolved, allIssues)
	stats.ManagedRules = validateCoverage(lists, cfg, cnRules, notCNRules, allIssues)
	stats.AdsRules = validateResolvedAds(resolved, cnRules, notCNRules, allIssues)
	stats.SemanticIntersections = countSemanticIntersections(cnRules, notCNRules)
	if stats.SemanticIntersections > *cfg.MaxParentChildIntersections {
		allIssues.add(
			"parent/child cross-root intersections increased from the allowed maximum %d to %d",
			*cfg.MaxParentChildIntersections,
			stats.SemanticIntersections,
		)
	}
}

func isPureRegionalAlias(list *sourceList, suffix string) bool {
	if list == nil || len(list.Rules) != 0 || len(list.Inclusions) != 1 {
		return false
	}
	target := list.Inclusions[0].Target
	return strings.HasPrefix(target, "category-") && strings.HasSuffix(target, suffix)
}

type filterState struct {
	Must map[string]bool
	Ban  map[string]bool
}

type includePathState struct {
	Node   string
	Filter filterState
	Path   []string
}

func validateRedundantInclusions(
	lists map[string]*sourceList,
	resolved map[string][]resolvedRule,
	allIssues *issues,
) {
	for parentName, parent := range lists {
		if len(parent.Inclusions) < 2 {
			continue
		}
		for candidateIndex, candidate := range parent.Inclusions {
			queue := make([]includePathState, 0, len(parent.Inclusions)-1)
			for index, alternate := range parent.Inclusions {
				if index == candidateIndex {
					continue
				}
				filter, valid := mergeFilter(filterState{}, alternate)
				if !valid {
					continue
				}
				queue = append(queue, includePathState{
					Node:   alternate.Target,
					Filter: filter,
					Path:   []string{alternate.Target},
				})
			}

			seen := make(map[string]bool)
			for len(queue) != 0 {
				current := queue[0]
				queue = queue[1:]
				stateKey := current.Node + "\x00" + filterSignature(current.Filter)
				if seen[stateKey] {
					continue
				}
				seen[stateKey] = true

				if current.Node == candidate.Target && contributionCovered(
					resolved[candidate.Target],
					filterFromInclusion(candidate),
					current.Filter,
				) {
					allIssues.add(
						"%s:%d redundantly includes %q, already reachable through %s",
						parentName,
						candidate.Line,
						candidate.Target,
						strings.Join(current.Path, " -> "),
					)
					break
				}

				nextList := lists[current.Node]
				if nextList == nil {
					continue
				}
				for _, next := range nextList.Inclusions {
					filter, valid := mergeFilter(current.Filter, next)
					if !valid {
						continue
					}
					path := append(slices.Clone(current.Path), next.Target)
					queue = append(queue, includePathState{Node: next.Target, Filter: filter, Path: path})
				}
			}
		}
	}
}

func contributionCovered(entries []resolvedRule, direct, alternate filterState) bool {
	for _, item := range entries {
		if matchesFilter(item, direct) && !matchesFilter(item, alternate) {
			return false
		}
	}
	return true
}

func matchesFilter(item resolvedRule, filter filterState) bool {
	for attr := range filter.Must {
		if !item.Attrs[attr] {
			return false
		}
	}
	for attr := range filter.Ban {
		if item.Attrs[attr] {
			return false
		}
	}
	return true
}

func filterFromInclusion(inc inclusion) filterState {
	return filterState{Must: inc.Must, Ban: inc.Ban}
}

func mergeFilter(base filterState, inc inclusion) (filterState, bool) {
	must := cloneBoolMap(base.Must)
	ban := cloneBoolMap(base.Ban)
	for attr := range inc.Must {
		must[attr] = true
	}
	for attr := range inc.Ban {
		ban[attr] = true
	}
	for attr := range must {
		if ban[attr] {
			return filterState{}, false
		}
	}
	return filterState{Must: must, Ban: ban}, true
}

func cloneBoolMap(source map[string]bool) map[string]bool {
	result := make(map[string]bool, len(source))
	for key, value := range source {
		result[key] = value
	}
	return result
}

func inclusionSignature(inc inclusion) string {
	return inc.Target + "\x00" + filterSignature(filterFromInclusion(inc))
}

func filterSignature(filter filterState) string {
	must := make([]string, 0, len(filter.Must))
	ban := make([]string, 0, len(filter.Ban))
	for attr := range filter.Must {
		must = append(must, attr)
	}
	for attr := range filter.Ban {
		ban = append(ban, attr)
	}
	sort.Strings(must)
	sort.Strings(ban)
	return strings.Join(must, ",") + "\x00" + strings.Join(ban, ",")
}

func validateResolvedSide(name string, entries []resolvedRule, forbidden string, allIssues *issues) {
	for _, item := range entries {
		if item.Attrs[forbidden] {
			allIssues.add("resolved list %s contains %s with @%s", name, printableKey(ruleKey(item.Type, item.Value)), forbidden)
		}
		if item.Attrs["cn"] && item.Attrs["!cn"] {
			allIssues.add("resolved list %s contains %s with both @cn and @!cn", name, printableKey(ruleKey(item.Type, item.Value)))
		}
	}
}

func validateExplicitAttributes(
	lists map[string]*sourceList,
	cnRules []resolvedRule,
	notCNRules []resolvedRule,
	allIssues *issues,
) {
	cnAttributed := attributedKeySet(cnRules, "cn")
	notCNAttributed := attributedKeySet(notCNRules, "!cn")
	for _, list := range lists {
		for _, item := range list.Rules {
			key := ruleKey(item.Type, item.Value)
			if item.Attrs["cn"] && !cnAttributed[key] {
				allIssues.add("%s:%d explicit @cn rule is missing from %s", item.List, item.Line, geoCN)
			}
			if item.Attrs["!cn"] && !notCNAttributed[key] {
				allIssues.add("%s:%d explicit @!cn rule is missing from %s", item.List, item.Line, geoNotCN)
			}
		}
	}
}

func validateCoverage(
	lists map[string]*sourceList,
	cfg config,
	cnRules []resolvedRule,
	notCNRules []resolvedRule,
	allIssues *issues,
) int {
	geoRules := append(slices.Clone(cnRules), notCNRules...)
	exact := resolvedKeySet(geoRules)
	domains := make(map[string]bool)
	for _, item := range geoRules {
		if item.Type == "domain" {
			domains[item.Value] = true
		}
	}
	managed := 0
	for name, list := range lists {
		if strings.HasPrefix(name, "tld-") {
			continue
		}
		if _, excluded := cfg.CoverageExcludedLists[name]; excluded {
			continue
		}
		for _, item := range list.Rules {
			managed++
			if ruleCovered(item, exact, domains) {
				continue
			}
			allIssues.add("%s:%d %s is not covered by either geographic root", name, item.Line, printableKey(ruleKey(item.Type, item.Value)))
		}
	}
	return managed
}

func ruleCovered(item rule, exact, domains map[string]bool) bool {
	if exact[ruleKey(item.Type, item.Value)] {
		return true
	}
	if item.Type != "domain" && item.Type != "full" {
		return false
	}
	for _, suffix := range domainSuffixes(item.Value) {
		if domains[suffix] {
			return true
		}
	}
	return false
}

func validateResolvedAds(
	resolved map[string][]resolvedRule,
	cnRules []resolvedRule,
	notCNRules []resolvedRule,
	allIssues *issues,
) int {
	expected := make(map[string]bool)
	for _, item := range append(slices.Clone(cnRules), notCNRules...) {
		if item.Attrs["ads"] {
			expected[resolvedSignature(item)] = true
		}
	}
	actualRules, exists := resolved[adsAll]
	if !exists {
		allIssues.add("built DAT does not contain %s", adsAll)
		return 0
	}
	actual := make(map[string]bool, len(actualRules))
	for _, item := range actualRules {
		actual[resolvedSignature(item)] = true
	}
	for signature := range expected {
		if !actual[signature] {
			allIssues.add("%s is missing derived advertising rule %s", adsAll, printableSignature(signature))
		}
	}
	for signature := range actual {
		if !expected[signature] {
			allIssues.add("%s contains non-derived rule %s", adsAll, printableSignature(signature))
		}
	}
	return len(actual)
}

func countSemanticIntersections(cnRules, notCNRules []resolvedRule) int {
	cnDomains, cnFull := domainAndFullSets(cnRules)
	notCNDomains, notCNFull := domainAndFullSets(notCNRules)
	pairs := make(map[string]bool)

	addDomainAncestors := func(value, leftType string, otherDomains map[string]bool, leftFirst bool) {
		for _, suffix := range domainSuffixes(value) {
			if !otherDomains[suffix] {
				continue
			}
			left := ruleKey(leftType, value)
			right := ruleKey("domain", suffix)
			if !leftFirst {
				left, right = right, left
			}
			pairs[left+"\x01"+right] = true
		}
	}
	for value := range cnDomains {
		addDomainAncestors(value, "domain", notCNDomains, true)
	}
	for value := range notCNDomains {
		addDomainAncestors(value, "domain", cnDomains, false)
	}
	for value := range cnFull {
		addDomainAncestors(value, "full", notCNDomains, true)
		if notCNFull[value] {
			pairs[ruleKey("full", value)+"\x01"+ruleKey("full", value)] = true
		}
	}
	for value := range notCNFull {
		addDomainAncestors(value, "full", cnDomains, false)
	}
	return len(pairs)
}

func domainAndFullSets(entries []resolvedRule) (map[string]bool, map[string]bool) {
	domains := make(map[string]bool)
	full := make(map[string]bool)
	for _, item := range entries {
		switch item.Type {
		case "domain":
			domains[item.Value] = true
		case "full":
			full[item.Value] = true
		}
	}
	return domains, full
}

func resolvedKeySet(entries []resolvedRule) map[string]bool {
	result := make(map[string]bool, len(entries))
	for _, item := range entries {
		result[ruleKey(item.Type, item.Value)] = true
	}
	return result
}

func attributedKeySet(entries []resolvedRule, attr string) map[string]bool {
	result := make(map[string]bool)
	for _, item := range entries {
		if item.Attrs[attr] {
			result[ruleKey(item.Type, item.Value)] = true
		}
	}
	return result
}

func resolvedSignature(item resolvedRule) string {
	attrs := make([]string, 0, len(item.Attrs))
	for attr := range item.Attrs {
		attrs = append(attrs, attr)
	}
	sort.Strings(attrs)
	return ruleKey(item.Type, item.Value) + "\x02" + strings.Join(attrs, "\x03")
}

func ruleKey(typ, value string) string {
	return typ + "\x00" + value
}

func printableKey(key string) string {
	return strings.Replace(key, "\x00", ":", 1)
}

func printableSignature(signature string) string {
	key, attrs, _ := strings.Cut(signature, "\x02")
	if attrs == "" {
		return printableKey(key)
	}
	return printableKey(key) + " @" + strings.ReplaceAll(attrs, "\x03", ",@")
}

func domainSuffixes(value string) []string {
	parts := strings.Split(value, ".")
	result := make([]string, 0, len(parts))
	for index := range parts {
		result = append(result, strings.Join(parts[index:], "."))
	}
	return result
}
