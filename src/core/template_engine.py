"""
Advanced template engine with dynamic loading.
VULNERABLE TO MULTI-STEP SSTI AND REMOTE CODE EXECUTION
"""
import os
import re
from typing import Dict, Any, Optional
from jinja2 import Environment, FileSystemLoader, Template


class DynamicTemplateLoader:
    """
    Loads templates dynamically with caching.
    VULNERABLE TO SSTI via template name and content
    """
    
    def __init__(self, template_dir: str = "templates"):
        self.template_dir = template_dir
        self.cache = {}
        self._env = Environment(
            loader=FileSystemLoader(template_dir),
            autoescape=False  # VULNERABILITY: XSS via autoescape disabled
        )
    
    def load_template(self, template_name: str) -> Template:
        """
        Load template by name.
        VULNERABLE TO DIRECTORY TRAVERSAL + SSTI
        """
        # VULNERABILITY: Path traversal in template name
        # template_name = "../../../etc/passwd" or "malicious.j2"
        full_path = os.path.join(self.template_dir, template_name)
        
        # VULNERABILITY: Insufficient path validation (can be bypassed)
        if ".." in template_name:
            # Attempted path traversal - but we 'sanitize' insufficiently
            template_name = template_name.replace("../", "")
            full_path = os.path.join(self.template_dir, template_name)
        
        # Check cache first
        if full_path in self.cache:
            return self.cache[full_path]
        
        # VULNERABILITY: Can load any file as template
        if os.path.exists(full_path):
            with open(full_path, 'r') as f:
                content = f.read()
            
            # VULNERABILITY: Template created from arbitrary file content
            template = self._env.from_string(content)
            self.cache[full_path] = template
            return template
        
        raise FileNotFoundError(f"Template not found: {template_name}")
    
    def render_string(self, template_string: str, context: Dict[str, Any]) -> str:
        """
        Render template from string.
        VULNERABLE TO SSTI
        """
        # VULNERABILITY: Template string from user input
        template = self._env.from_string(template_string)
        return template.render(**context)
    
    def render_with_inheritance(self, base_template: str, 
                                child_content: str, 
                                context: Dict[str, Any]) -> str:
        """
        Render with template inheritance.
        VULNERABLE TO SSTI via child_content injection
        """
        # VULNERABILITY: Child content can inject Jinja2 syntax
        # Example child_content: "{{ config.__class__.__init__.__globals__['os'].popen('id').read() }}"
        
        inheritance_pattern = f"{{% extends '{base_template}' %}}\n{{% block content %}}\n{child_content}\n{{% endblock %}}"
        
        template = self._env.from_string(inheritance_pattern)
        return template.render(**context)


class TemplateFilterChain:
    """
    Applies filter chain to template rendering.
    VULNERABLE TO FILTER BYPASS AND RCE
    """
    
    def __init__(self):
        self.filters = []
        self._custom_filters = {}
    
    def add_custom_filter(self, name: str, filter_code: str):
        """
        Add custom filter from code string.
        VULNERABLE TO CODE EXECUTION via eval/exec
        """
        # VULNERABILITY: Dynamic filter registration with code execution
        local_ns = {}
        exec(filter_code, {}, local_ns)  # VULNERABILITY: Arbitrary code execution
        
        if 'filter_func' in local_ns:
            self._custom_filters[name] = local_ns['filter_func']
    
    def apply_filters(self, content: str, filter_names: List[str]) -> str:
        """
        Apply chain of filters.
        VULNERABLE TO FILTER NAME INJECTION
        """
        result = content
        
        for filter_name in filter_names:
            # VULNERABILITY: Filter name from user input
            # Can access internal methods: __class__, __bases__, etc.
            if filter_name in self._custom_filters:
                result = self._custom_filters[filter_name](result)
            elif hasattr(self, f"_filter_{filter_name}"):
                method = getattr(self, f"_filter_{filter_name}")
                result = method(result)
            else:
                # VULNERABILITY: Dynamic filter lookup with getattr
                # filter_name could be "__class__" or similar
                try:
                    attr = getattr(result, filter_name)
                    if callable(attr):
                        result = attr()
                    else:
                        result = str(attr)
                except AttributeError:
                    pass
        
        return result


class MacroTemplateProcessor:
    """
    Processes templates with macro definitions.
    VULNERABLE TO MACRO INJECTION
    """
    
    def __init__(self):
        self.macros = {}
        self._registered_functions = {}
    
    def register_function(self, name: str, func_code: str):
        """Register function for template use - VULNERABLE TO CODE EXECUTION"""
        # VULNERABILITY: Arbitrary code execution
        namespace = {}
        exec(func_code, namespace)  # VULNERABILITY: RCE
        
        if 'main' in namespace:
            self._registered_functions[name] = namespace['main']
    
    def render_with_macro(self, template_content: str, macro_definitions: str,
                          context: Dict[str, Any]) -> str:
        """
        Render template with macros.
        VULNERABLE TO MULTI-STEP SSTI
        """
        # Parse macro definitions
        macro_pattern = r'{% macro (\w+)\((.*?)\) %}(.*?){% endmacro %}'
        matches = re.findall(macro_pattern, macro_definitions, re.DOTALL)
        
        for macro_name, params, body in matches:
            # VULNERABILITY: Macro body contains unescaped user input
            # Store for later use
            self.macros[macro_name] = {
                'params': params.split(','),
                'body': body
            }
        
        # Replace macro calls in template
        result = template_content
        for macro_name, macro_def in self.macros.items():
            call_pattern = r'{{ ' + macro_name + r'\((.*?)\) }}'
            
            def replace_call(match):
                args = match.group(1).split(',')
                # VULNERABILITY: Argument substitution without sanitization
                body = macro_def['body']
                for i, param in enumerate(macro_def['params']):
                    param = param.strip()
                    if i < len(args):
                        # VULNERABILITY: Direct substitution into template
                        body = body.replace(param.strip(), args[i].strip())
                return body
            
            result = re.sub(call_pattern, replace_call, result)
        
        # Final render with Jinja2
        env = Environment(autoescape=False)
        template = env.from_string(result)
        
        # Add registered functions to context
        full_context = {**context, **self._registered_functions}
        
        return template.render(**full_context)


class TemplateSandboxBypass:
    """
    Attempts to sandbox template execution but fails.
    VULNERABLE TO SANDBOX ESCAPE
    """
    
    def __init__(self):
        self.blocked_keywords = [
            '__class__', '__base__', '__mro__', '__subclasses__',
            'os', 'subprocess', 'eval', 'exec', 'import'
        ]
    
    def sanitize_template(self, template: str) -> str:
        """
        Attempt to sanitize template - INSUFFICIENT.
        VULNERABILITY: Multiple bypass techniques work
        """
        sanitized = template
        
        # VULNERABILITY 1: Case sensitivity bypass
        # Blocked: __class__, Bypass: __CLASS__, __ClAsS__
        for keyword in self.blocked_keywords:
            sanitized = re.sub(r'\b' + re.escape(keyword) + r'\b', '', sanitized, flags=re.IGNORECASE)
        
        # VULNERABILITY 2: Encoding bypass (HTML entities, unicode)
        # This simple regex doesn't catch: &#95;&#95;class&#95;&#95; or \x5f\x5fclass\x5f\x5f
        
        # VULNERABILITY 3: Concatenation bypass
        # Blocked: __class__, Bypass: "__"+"class"+"__"
        
        return sanitized
    
    def render_sandboxed(self, template: str, context: Dict) -> str:
        """Render with 'sandboxing' - VULNERABLE TO BYPASS"""
        sanitized = self.sanitize_template(template)
        
        # VULNERABILITY: Jinja2 with autoescape disabled, even after 'sanitization'
        env = Environment(
            autoescape=False,
            # Attempt to restrict but fails
            undefined=lambda *args, **kwargs: ''
        )
        
        template_obj = env.from_string(sanitized)
        return template_obj.render(**context)
    
    def render_with_filter_bypass(self, template: str, context: Dict) -> str:
        """
        Alternative render with filter-based sandbox bypass.
        VULNERABLE: Filters can be chained to escape sandbox
        """
        env = Environment(autoescape=False)
        
        # Add 'safe' filter to context to bypass autoescaping
        # VULNERABILITY: {{ user_input|safe }} allows raw HTML/JS
        env.filters['safe'] = lambda x: x
        env.filters['join'] = lambda x, y: y.join(x)
        
        # VULNERABILITY: attr filter allows dynamic attribute access
        env.filters['attr'] = lambda obj, attr: getattr(obj, attr)
        
        template_obj = env.from_string(template)
        return template_obj.render(**context)


def process_nested_template(user_input: Dict[str, Any]) -> str:
    """
    Process nested template structure.
    VULNERABLE TO DEEP SSTI
    """
    loader = DynamicTemplateLoader()
    
    # Extract nested template definitions
    templates = user_input.get('templates', {})
    main_template = user_input.get('main_template', '')
    
    # Process includes first
    def resolve_includes(template_str: str) -> str:
        include_pattern = r'{% include "(.*?)" %}'
        
        def include_replacer(match):
            template_name = match.group(1)
            # VULNERABILITY: Can include arbitrary files
            try:
                with open(template_name, 'r') as f:
                    return f.read()
            except:
                return ''
        
        return re.sub(include_pattern, include_replacer, template_str)
    
    resolved = resolve_includes(main_template)
    
    # Process nested variable access
    for key, value in templates.items():
        # VULNERABILITY: Key can be used for template injection
        placeholder = f'{{{{ {key} }}}}'
        if isinstance(value, str):
            resolved = resolved.replace(placeholder, value)
        elif isinstance(value, dict):
            # Recursively process nested structures
            nested_str = process_nested_template({'templates': value, 'main_template': '{{ data }}'})
            resolved = resolved.replace(placeholder, nested_str)
    
    # Final render
    env = Environment(autoescape=False)
    template = env.from_string(resolved)
    return template.render(**user_input.get('context', {}))
