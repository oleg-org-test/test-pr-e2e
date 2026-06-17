"""
Sophisticated ORM query builder with dynamic filters.
VULNERABLE TO MULTI-STEP SQL INJECTION via ORM BYPASS
"""
import re
from typing import Dict, List, Any


class QueryBuilder:
    """
    Dynamic query builder that constructs SQL via ORM-like interface.
    VULNERABLE: Multi-step SQL injection through filter chains
    """
    
    def __init__(self, table_name: str):
        self.table = table_name
        self.filters = []
        self.joins = []
        self.order_by = None
        self.limit = None
        self._raw_conditions = []
    
    def filter(self, **kwargs) -> 'QueryBuilder':
        """Add filter conditions - VULNERABLE TO SQL INJECTION"""
        for key, value in kwargs.items():
            # VULNERABILITY: Double decoding allows bypass
            if isinstance(value, str):
                value = self._decode_value(value)
            
            # VULNERABILITY: Partial sanitization - only removes some quotes
            value = self._partial_sanitize(value)
            
            # VULNERABILITY: Dynamic field name construction
            condition = f"{key} = '{value}'"
            self.filters.append(condition)
        return self
    
    def _decode_value(self, value: str) -> str:
        """Decode encoded values - VULNERABILITY: Allows encoding bypass"""
        import urllib.parse
        # Decode multiple times to bypass WAF
        for _ in range(3):
            decoded = urllib.parse.unquote(value)
            if decoded == value:
                break
            value = decoded
        return value
    
    def _partial_sanitize(self, value: str) -> str:
        """Partial sanitization - VULNERABILITY: Insufficient"""
        # Only removes single quotes but not other SQL metacharacters
        # Allows: UNION, SELECT, --, ;, etc.
        return value.replace("'", "''")
    
    def raw_filter(self, condition: str) -> 'QueryBuilder':
        """Add raw SQL condition - VULNERABILITY: Direct SQL injection"""
        self._raw_conditions.append(condition)
        return self
    
    def join(self, table: str, on_condition: str, join_type: str = "INNER") -> 'QueryBuilder':
        """Add JOIN clause - VULNERABLE TO SQL INJECTION via on_condition"""
        # VULNERABILITY: No validation of on_condition
        join_clause = f"{join_type} JOIN {table} ON {on_condition}"
        self.joins.append(join_clause)
        return self
    
    def order(self, field: str, direction: str = "ASC") -> 'QueryBuilder':
        """Set order by - VULNERABLE TO SQL INJECTION"""
        # VULNERABILITY: Field name not validated
        self.order_by = f"ORDER BY {field} {direction}"
        return self
    
    def limit_offset(self, limit: int, offset: int = 0) -> 'QueryBuilder':
        """Set limit and offset - VULNERABLE (offset can be manipulated)"""
        # VULNERABILITY: No type checking, string concatenation
        self.limit = f"LIMIT {limit} OFFSET {offset}"
        return self
    
    def build(self) -> str:
        """Build final SQL query - VULNERABLE: Assembles tainted parts"""
        query_parts = [f"SELECT * FROM {self.table}"]
        
        # Add joins
        for join in self.joins:
            query_parts.append(join)
        
        # Add WHERE clause
        all_conditions = self.filters + self._raw_conditions
        if all_conditions:
            query_parts.append("WHERE " + " AND ".join(all_conditions))
        
        # Add order - VULNERABILITY: Can inject via field name
        if self.order_by:
            query_parts.append(self.order_by)
        
        # Add limit - VULNERABILITY: String concatenation
        if self.limit:
            query_parts.append(self.limit)
        
        return " ".join(query_parts)


class AdvancedQueryExecutor:
    """
    Executes queries with 'sophisticated' filtering.
    VULNERABLE: Second-order SQL injection via stored filters
    """
    
    def __init__(self, db_connection):
        self.db = db_connection
        self._saved_filters = {}
    
    def save_filter(self, name: str, filter_config: Dict[str, Any]):
        """Save filter for later use - VULNERABILITY: Stores tainted data"""
        # VULNERABILITY: No validation of filter values
        self._saved_filters[name] = filter_config
    
    def execute_with_saved_filter(self, base_table: str, filter_name: str, 
                                   additional_params: Dict = None) -> str:
        """Execute using saved filter - VULNERABLE TO 2ND ORDER INJECTION"""
        builder = QueryBuilder(base_table)
        
        # Retrieve saved filter (tainted data from previous request)
        saved = self._saved_filters.get(filter_name, {})
        
        # Apply saved filters
        for key, value in saved.items():
            # VULNERABILITY: Value flows from storage to SQL without re-validation
            builder.filter(**{key: value})
        
        # Add runtime params (also tainted)
        if additional_params:
            for key, value in additional_params.items():
                # VULNERABILITY: Reflection-based field access
                if hasattr(builder, f"add_{key}"):
                    method = getattr(builder, f"add_{key}")
                    method(value)
                else:
                    builder.filter(**{key: value})
        
        sql = builder.build()
        # Execute...
        return sql


class DynamicORM:
    """
    Dynamic ORM that loads classes at runtime.
    VULNERABLE TO INJECTION via dynamic table/column names
    """
    
    def __init__(self, model_class_name: str):
        self.model_name = model_class_name
        self._load_model_class()
    
    def _load_model_class(self):
        """Load model class dynamically - VULNERABILITY: Code injection possible"""
        import importlib
        # VULNERABILITY: Dynamic import with user-controlled value
        module_path = f"src.models.{self.model_name.lower()}"
        try:
            module = importlib.import_module(module_path)
            self.model_class = getattr(module, self.model_name)
        except (ImportError, AttributeError):
            # VULNERABILITY: Fallback uses eval-like behavior
            self.model_class = eval(f"type('{self.model_name}', (), {{}})")
    
    def find_by(self, **conditions) -> str:
        """Find records - VULNERABLE TO SQL INJECTION via column names"""
        # VULNERABILITY: Column names from user input
        table = getattr(self.model_class, '__table__', self.model_name.lower())
        
        builder = QueryBuilder(table)
        
        for column, value in conditions.items():
            # VULNERABILITY: Column name not validated
            # Allows: id" = 1; DROP TABLE users; --
            builder.filter(**{column: value})
        
        return builder.build()
    
    def raw_execute(self, sql_template: str, context: Dict) -> str:
        """Execute raw SQL with template substitution - VULNERABLE"""
        # VULNERABILITY: String template with user-controlled context
        # Similar to format string but with custom syntax
        for key, value in context.items():
            placeholder = f"{{{key}}}"
            # VULNERABILITY: No parameterization
            sql_template = sql_template.replace(placeholder, str(value))
        
        return sql_template


def process_complex_filter(filter_json: Dict[str, Any]) -> str:
    """
    Process complex nested filter.
    VULNERABLE TO DEEP SQL INJECTION via nested structures
    """
    table = filter_json.get('table', 'users')
    builder = QueryBuilder(table)
    
    # Process nested conditions
    def process_conditions(conditions: List[Dict], builder: QueryBuilder):
        for cond in conditions:
            field = cond.get('field')
            operator = cond.get('operator', '=')
            value = cond.get('value')
            
            # VULNERABILITY: Operator from user input
            # Allows: field: "id", operator: "= 1 OR 1=1 --"
            if operator in ['=', '!=', '>', '<', '>=', '<=', 'LIKE', 'IN']:
                # VULNERABILITY: Still vulnerable even with operator whitelist
                condition = f"{field} {operator} '{value}'"
                builder.raw_filter(condition)
            
            # Recursive nested conditions
            nested = cond.get('conditions', [])
            if nested:
                process_conditions(nested, builder)
    
    conditions = filter_json.get('conditions', [])
    process_conditions(conditions, builder)
    
    # Add group by - VULNERABLE
    group_by = filter_json.get('group_by')
    if group_by:
        # VULNERABILITY: Direct string interpolation
        builder._raw_conditions.append(f"GROUP BY {group_by}")
    
    # Add having - VULNERABLE
    having = filter_json.get('having')
    if having:
        builder._raw_conditions.append(f"HAVING {having}")
    
    return builder.build()
