package relay

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
)

type SQLRequestError struct {
	Code    string
	Message string
	Status  int
}

func (e *SQLRequestError) Error() string { return e.Message }

type SQLUpstreamError struct {
	Message string
}

func (e *SQLUpstreamError) Error() string { return e.Message }

type SQLExecutionError struct {
	Message string
	PgCode  string
}

func (e *SQLExecutionError) Error() string { return e.Message }

type SQLQuery struct {
	SQL    string
	Params []any
}

type ParsedSQLRequest struct {
	Queries []SQLQuery
	MaxRows int
}

type SQLResultRow struct {
	Columns   []string         `json:"columns"`
	Rows      []map[string]any `json:"rows"`
	RowCount  int              `json:"rowCount"`
	Truncated bool             `json:"truncated"`
	Command   string           `json:"command"`
}

type SQLResponse struct {
	Results []SQLResultRow `json:"results"`
}

func sqlRequestErr(code, message string, status int) *SQLRequestError {
	if status == 0 {
		status = 400
	}
	return &SQLRequestError{Code: code, Message: message, Status: status}
}

func decodeJSONPreserveNumbers(raw []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var value any
	if err := dec.Decode(&value); err != nil {
		return nil, err
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return nil, errors.New("trailing data")
	}
	return value, nil
}

func convertJSONValue(value any) any {
	switch v := value.(type) {
	case json.Number:
		text := v.String()
		if i, err := strconv.ParseInt(text, 10, 64); err == nil {
			return i
		}
		if f, err := strconv.ParseFloat(text, 64); err == nil {
			return f
		}
		return text
	case []any:
		out := make([]any, len(v))
		for i, item := range v {
			out[i] = convertJSONValue(item)
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(v))
		for key, item := range v {
			out[key] = convertJSONValue(item)
		}
		return out
	default:
		return v
	}
}

func parseSQLRequest(rawBody string) (*ParsedSQLRequest, error) {
	decoded, err := decodeJSONPreserveNumbers([]byte(rawBody))
	if err != nil {
		return nil, sqlRequestErr("invalid_json", "request body must be valid JSON", 400)
	}
	input, ok := decoded.(map[string]any)
	if !ok {
		return nil, sqlRequestErr("invalid_request", "request body must be a JSON object", 400)
	}
	var inputParams []any
	if rawParams, exists := input["params"]; exists {
		paramList, ok := rawParams.([]any)
		if !ok {
			return nil, sqlRequestErr("invalid_params", "params must be an array", 400)
		}
		inputParams = make([]any, len(paramList))
		for i, p := range paramList {
			inputParams[i] = convertJSONValue(p)
		}
	}
	var queries []SQLQuery
	if sqlText, ok := input["sql"].(string); ok {
		params := []any{}
		if inputParams != nil {
			params = inputParams
		}
		queries = append(queries, SQLQuery{SQL: sqlText, Params: params})
	} else if sqlList, ok := input["sql"].([]any); ok {
		for _, entry := range sqlList {
			statement, ok := entry.(string)
			if !ok {
				return nil, sqlRequestErr("invalid_sql", "sql array entries must be strings", 400)
			}
			queries = append(queries, SQLQuery{SQL: statement})
		}
	}
	if rawStatements, exists := input["statements"]; exists && rawStatements != nil {
		statementList, ok := rawStatements.([]any)
		if !ok {
			return nil, sqlRequestErr("invalid_sql", "statements must be an array", 400)
		}
		if len(queries) > 0 {
			return nil, sqlRequestErr("invalid_request", "use either sql or statements, not both", 400)
		}
		for _, entry := range statementList {
			statement, ok := entry.(string)
			if !ok {
				return nil, sqlRequestErr("invalid_sql", "statements entries must be strings", 400)
			}
			queries = append(queries, SQLQuery{SQL: statement})
		}
	}
	if len(queries) == 0 {
		return nil, sqlRequestErr("invalid_sql", "provide sql (string or string[]) or statements (string[])", 400)
	}
	if len(queries) > sqlMaxStatements {
		return nil, sqlRequestErr("too_many_statements", fmt.Sprintf("at most %d statements per request", sqlMaxStatements), 400)
	}
	for _, query := range queries {
		if strings.TrimSpace(query.SQL) == "" {
			return nil, sqlRequestErr("invalid_sql", "SQL statements must not be empty", 400)
		}
	}

	maxRows := sqlDefaultMaxRows
	if rawMaxRows, exists := input["maxRows"]; exists && rawMaxRows != nil {
		var numeric float64
		switch v := rawMaxRows.(type) {
		case json.Number:
			parsed, parseErr := strconv.ParseFloat(v.String(), 64)
			if parseErr != nil {
				return nil, sqlRequestErr("invalid_max_rows", fmt.Sprintf("maxRows must be between 1 and %d", sqlMaxMaxRows), 400)
			}
			numeric = parsed
		case float64:
			numeric = v
		case string:
			parsed, parseErr := strconv.ParseFloat(v, 64)
			if parseErr != nil {
				return nil, sqlRequestErr("invalid_max_rows", fmt.Sprintf("maxRows must be between 1 and %d", sqlMaxMaxRows), 400)
			}
			numeric = parsed
		default:
			return nil, sqlRequestErr("invalid_max_rows", fmt.Sprintf("maxRows must be between 1 and %d", sqlMaxMaxRows), 400)
		}
		if math.Trunc(numeric) != numeric || numeric < 1 || numeric > sqlMaxMaxRows {
			return nil, sqlRequestErr("invalid_max_rows", fmt.Sprintf("maxRows must be between 1 and %d", sqlMaxMaxRows), 400)
		}
		maxRows = int(numeric)
	}
	return &ParsedSQLRequest{Queries: queries, MaxRows: maxRows}, nil
}

func normalizeSQLValue(value any, oid uint32) any {
	if value == nil {
		return nil
	}
	switch v := value.(type) {
	case []byte:
		if oid == 114 || oid == 3802 {
			var parsed any
			if json.Unmarshal(v, &parsed) == nil {
				return parsed
			}
		}
		if utf8.Valid(v) {
			return string(v)
		}
		return base64.StdEncoding.EncodeToString(v)
	case time.Time:
		return v.Format(time.RFC3339Nano)
	case int64:
		if oid == 20 {
			return strconv.FormatInt(v, 10)
		}
		return v
	case pgtype.Numeric:
		if value, err := v.Value(); err == nil {
			return value
		}
		return fmt.Sprint(v)
	case pgtype.Interval:
		return fmt.Sprint(v)
	case pgtype.Time:
		return fmt.Sprint(v)
	case fmt.Stringer:
		return v.String()
	default:
		return value
	}
}

func commandTagName(tag pgconn.CommandTag) string {
	text := strings.TrimSpace(tag.String())
	if text == "" {
		return ""
	}
	parts := strings.Fields(text)
	return parts[0]
}

func executeSQLQueries(plan *SQLPlan, rawBody string) (*SQLResponse, error) {
	parsed, err := parseSQLRequest(rawBody)
	if err != nil {
		return nil, err
	}
	connStringURL := &url.URL{
		Scheme: "postgres",
		User:   url.UserPassword(plan.User, plan.Password),
		Host:   net.JoinHostPort(plan.Host, strconv.Itoa(plan.Port)),
		Path:   "/" + plan.Database,
	}
	query := connStringURL.Query()
	sslMode := plan.SSLMode
	if sslMode == "" {
		sslMode = "verify-full"
	}
	query.Set("sslmode", sslMode)
	query.Set("connect_timeout", "5")
	query.Set("application_name", "claimcheck-sql-relay")
	if plan.TimeoutMs > 0 {
		query.Set("statement_timeout", strconv.Itoa(plan.TimeoutMs))
	}
	connStringURL.RawQuery = query.Encode()

	config, parseErr := pgx.ParseConfig(connStringURL.String())
	if parseErr != nil {
		return nil, &SQLUpstreamError{Message: SanitizeErrorMessage(parseErr, plan.Password)}
	}
	config.DefaultQueryExecMode = pgx.QueryExecModeSimpleProtocol
	config.DialFunc = safeDialContext

	connectCtx, connectCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer connectCancel()
	conn, connectErr := pgx.ConnectConfig(connectCtx, config)
	if connectErr != nil {
		return nil, &SQLUpstreamError{Message: SanitizeErrorMessage(connectErr, plan.Password)}
	}
	defer conn.Close(context.Background())

	results := []SQLResultRow{}
	queryTimeout := time.Duration(plan.TimeoutMs) * time.Millisecond
	if plan.TimeoutMs <= 0 {
		queryTimeout = 15 * time.Second
	}
	for _, q := range parsed.Queries {
		queryCtx, queryCancel := context.WithTimeout(context.Background(), queryTimeout)
		rows, queryErr := conn.Query(queryCtx, q.SQL, q.Params...)
		if queryErr == nil {
			fields := rows.FieldDescriptions()
			columns := make([]string, len(fields))
			for i, field := range fields {
				columns[i] = field.Name
			}
			visibleRows := []map[string]any{}
			truncated := false
			budget := sqlMaxResponseChars
			for rows.Next() {
				if len(visibleRows) >= parsed.MaxRows {
					truncated = true
					break
				}
				values, valueErr := rows.Values()
				if valueErr != nil {
					queryErr = valueErr
					break
				}
				row := make(map[string]any, len(columns))
				for i, value := range values {
					colName := "?column?"
					var oid uint32
					if i < len(fields) {
						colName = fields[i].Name
						oid = fields[i].DataTypeOID
					}
					row[colName] = normalizeSQLValue(value, oid)
				}
				rowJSON, marshalErr := json.Marshal(row)
				if marshalErr != nil {
					queryErr = marshalErr
					break
				}
				if len(rowJSON) > budget {
					rows.Close()
					queryCancel()
					return nil, sqlRequestErr("result_too_large", "SQL result is too large; add a LIMIT or select fewer columns", 413)
				}
				budget -= len(rowJSON) + 1
				visibleRows = append(visibleRows, row)
			}
			rows.Close()
			if queryErr == nil {
				queryErr = rows.Err()
			}
			tag := rows.CommandTag()
			queryCancel()
			if queryErr != nil {
				if isPgError(queryErr) {
					pgErr := pgErrorInfo(queryErr)
					return nil, &SQLExecutionError{
						Message: SanitizeErrorMessage(queryErr, plan.Password),
						PgCode:  pgErr,
					}
				}
				pgCode := ""
				if errors.Is(queryErr, context.DeadlineExceeded) {
					pgCode = "57014"
				}
				return nil, &SQLExecutionError{
					Message: SanitizeErrorMessage(queryErr, plan.Password),
					PgCode:  pgCode,
				}
			}
			rowCount := int(tag.RowsAffected())
			if len(visibleRows) > 0 && rowCount == 0 {
				rowCount = len(visibleRows)
			}
			results = append(results, SQLResultRow{
				Columns:   columns,
				Rows:      visibleRows,
				RowCount:  rowCount,
				Truncated: truncated,
				Command:   commandTagName(tag),
			})
			continue
		}
		queryCancel()
		if isPgError(queryErr) {
			return nil, &SQLExecutionError{
				Message: SanitizeErrorMessage(queryErr, plan.Password),
				PgCode:  pgErrorInfo(queryErr),
			}
		}
		pgCode := ""
		if errors.Is(queryErr, context.DeadlineExceeded) {
			pgCode = "57014"
		}
		return nil, &SQLExecutionError{
			Message: SanitizeErrorMessage(queryErr, plan.Password),
			PgCode:  pgCode,
		}
	}
	response := &SQLResponse{Results: results}
	if len(mustJSON(response)) > sqlMaxResponseChars {
		return nil, sqlRequestErr("result_too_large", "SQL result is too large; add a LIMIT or select fewer columns", 413)
	}
	return response, nil
}

func isPgError(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr)
}

func pgErrorInfo(err error) string {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		return pgErr.Code
	}
	return ""
}
