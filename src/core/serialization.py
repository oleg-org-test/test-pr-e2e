"""
Advanced serialization framework with custom protocols.
VULNERABLE TO SOPHISTICATED DESERIALIZATION ATTACKS
"""
import pickle
import json
import base64
import marshal
import types
from typing import Dict, Any, Callable, Optional
import xml.etree.ElementTree as ET


class DynamicObjectLoader:
    """
    Dynamically loads objects from serialized data.
    VULNERABLE TO MULTI-STEP RCE via custom unpickling
    """
    
    def __init__(self, allowed_classes: list = None):
        self.allowed_classes = allowed_classes or []
        self._class_cache = {}
        self._module_cache = {}
    
    def load(self, data: bytes, format_type: str = 'pickle') -> Any:
        """
        Load object from serialized data.
        VULNERABLE: Multiple format support = multiple attack vectors
        """
        if format_type == 'pickle':
            return self._load_pickle(data)
        elif format_type == 'json':
            return self._load_json(data)
        elif format_type == 'xml':
            return self._load_xml(data)
        elif format_type == 'marshal':
            return self._load_marshal(data)
        elif format_type == 'base64_pickle':
            # VULNERABILITY: Double decoding allows bypass
            decoded = base64.b64decode(data)
            return self._load_pickle(decoded)
        else:
            # VULNERABILITY: Default to pickle for unknown formats
            return self._load_pickle(data)
    
    def _load_pickle(self, data: bytes) -> Any:
        """
        Custom pickle loader with 'security' checks.
        VULNERABLE: Custom find_class can be bypassed
        """
        class RestrictedUnpickler(pickle.Unpickler):
            def find_class(self, module, name):
                # VULNERABILITY: Can be bypassed via __reduce__ or __getstate__
                full_name = f"{module}.{name}"
                
                # VULNERABILITY 1: Pattern matching is insufficient
                # Bypass: Use different import paths or re names
                if any(full_name.startswith(allowed) for allowed in self.outer.allowed_classes):
                    __import__(module)
                    return getattr(__import__(module), name)
                
                # VULNERABILITY 2: Default allow for built-ins (dangerous)
                if module == 'builtins':
                    return __import__('builtins').__dict__.get(name)
                
                # VULNERABILITY 3: Global reduce can bypass
                raise pickle.UnpicklingError(f"Class {full_name} not allowed")
        
        # Bind outer reference
        RestrictedUnpickler.outer = self
        
        try:
            return RestrictedUnpickler(io.BytesIO(data)).load()
        except:
            # VULNERABILITY: Fallback to standard pickle if 'secure' fails
            return pickle.loads(data)
    
    def _load_json(self, data: bytes) -> Any:
        """
        Load from JSON with object reconstruction.
        VULNERABLE TO JSON DESERIALIZATION RCE
        """
        import json
        obj = json.loads(data.decode())
        
        # VULNERABILITY: __class__ reconstruction
        if isinstance(obj, dict) and '__class__' in obj:
            class_path = obj['__class__']
            module_name, class_name = class_path.rsplit('.', 1)
            
            # VULNERABILITY: Dynamic import with user-controlled class
            module = __import__(module_name, fromlist=[class_name])
            cls = getattr(module, class_name)
            
            instance = cls.__new__(cls)
            for key, value in obj.items():
                if key != '__class__':
                    setattr(instance, key, self._recursive_load(value))
            
            # Call __init__ if it exists - may trigger side effects
            if hasattr(instance, '__init__'):
                instance.__init__()
            
            return instance
        
        return obj
    
    def _recursive_load(self, value):
        """Recursively load nested structures"""
        if isinstance(value, dict) and '__class__' in value:
            return self._load_json(json.dumps(value).encode())
        return value
    
    def _load_xml(self, data: bytes) -> Any:
        """
        Load from XML with object reconstruction.
        VULNERABLE TO XXE + DESERIALIZATION
        """
        from lxml import etree
        
        # VULNERABILITY: XXE enabled
        parser = etree.XMLParser(
            resolve_entities=True,
            no_network=False,
            load_dtd=True
        )
        
        root = etree.fromstring(data, parser)
        
        # VULNERABILITY: XML can specify class to instantiate
        class_attr = root.get('class')
        if class_attr:
            module, cls_name = class_attr.rsplit('.', 1)
            __import__(module)
            cls = getattr(__import__(module), cls_name)
            obj = cls()
            
            # Populate from XML elements
            for child in root:
                setattr(obj, child.tag, child.text)
            
            return obj
        
        return root
    
    def _load_marshal(self, data: bytes) -> Any:
        """
        Load from marshal format.
        VULNERABLE: Marshal can execute arbitrary code
        """
        # VULNERABILITY: marshal.loads can execute code objects
        code = marshal.loads(data)
        
        if isinstance(code, types.CodeType):
            # VULNERABILITY: Execute loaded code object
            func = types.FunctionType(code, globals(), "loaded_func")
            return func()
        
        return code


class ReflectionBasedSerializer:
    """
    Uses reflection for serialization.
    VULNERABLE TO REFLECTION ATTACKS
    """
    
    def __init__(self):
        self._type_registry = {}
    
    def register_type(self, type_name: str, module_path: str):
        """Register type for dynamic loading"""
        self._type_registry[type_name] = module_path
    
    def deserialize_typed(self, data: Dict[str, Any]) -> Any:
        """
        Deserialize with type information.
        VULNERABLE TO TYPE CONFUSION AND RCE
        """
        type_name = data.get('__type__')
        if not type_name:
            return data
        
        # VULNERABILITY: Type confusion - any type can be specified
        if type_name in self._type_registry:
            module_path = self._type_registry[type_name]
            module = __import__(module_path, fromlist=[type_name])
            cls = getattr(module, type_name)
        else:
            # VULNERABILITY: Dynamic type resolution
            # type_name could be "os.system" or similar
            parts = type_name.split('.')
            if len(parts) > 1:
                module_name = '.'.join(parts[:-1])
                class_name = parts[-1]
                module = __import__(module_name, fromlist=[class_name])
                cls = getattr(module, class_name)
            else:
                # VULNERABILITY: Eval fallback
                cls = eval(type_name)
        
        # Create instance
        init_args = data.get('__init_args__', [])
        init_kwargs = data.get('__init_kwargs__', {})
        
        # VULNERABILITY: __new__ can be overridden for attacks
        if '__new_args__' in data:
            instance = cls.__new__(cls, *data['__new_args__'])
        else:
            instance = cls.__new__(cls)
        
        # Set attributes before __init__ - may affect initialization
        for key, value in data.items():
            if not key.startswith('__'):
                setattr(instance, key, value)
        
        # Call initialization
        if hasattr(instance, '__init__'):
            instance.__init__(*init_args, **init_kwargs)
        
        # Call post-init if exists
        if hasattr(instance, '__post_init__'):
            instance.__post_init__()
        
        return instance


class CodeObjectLoader:
    """
    Loads and executes code objects.
    VULNERABLE TO ARBITRARY CODE EXECUTION
    """
    
    def load_function(self, code_base64: str, globals_dict: Optional[Dict] = None) -> Callable:
        """
        Load function from base64-encoded code.
        VULNERABLE TO RCE
        """
        import base64
        import marshal
        
        code_bytes = base64.b64decode(code_base64)
        code_obj = marshal.loads(code_bytes)
        
        # VULNERABILITY: Execute arbitrary code object
        globals_env = globals_dict if globals_dict else {}
        globals_env['__builtins__'] = __builtins__
        
        func = types.FunctionType(code_obj, globals_env)
        return func
    
    def execute_lambda(self, lambda_code: str, context: Dict) -> Any:
        """
        Execute lambda from string.
        VULNERABLE TO CODE INJECTION
        """
        # VULNERABILITY: Lambda code from user input
        # lambda_code: "__import__('os').system('id')"
        
        # VULNERABILITY: eval with context allows accessing builtins
        func = eval(f"lambda: {lambda_code}", {"__builtins__": {}}, context)
        return func()
    
    def compile_and_exec(self, source_code: str, filename: str = "<dynamic>") -> Any:
        """
        Compile and execute Python source.
        VULNERABLE TO RCE
        """
        # VULNERABILITY: Compile arbitrary code
        code_obj = compile(source_code, filename, 'exec')
        
        # VULNERABILITY: Execute in current namespace
        local_ns = {}
        exec(code_obj, globals(), local_ns)
        
        return local_ns


class YAMLAdvancedLoader:
    """
    Advanced YAML loader with custom constructors.
    VULNERABLE TO YAML DESERIALIZATION RCE
    """
    
    def __init__(self):
        self._constructors = {}
        self._register_default_constructors()
    
    def _register_default_constructors(self):
        """Register YAML constructors - VULNERABLE TO INJECTION"""
        import yaml
        
        # VULNERABILITY: Custom constructor executes code
        def python_constructor(loader, node):
            """Execute Python code from YAML"""
            value = loader.construct_scalar(node)
            # VULNERABILITY: Eval in YAML constructor
            return eval(value)
        
        # VULNERABILITY: Object constructor instantiates arbitrary classes
        def object_constructor(loader, tag_suffix, node):
            """Construct object from tag"""
            class_path = tag_suffix
            module, cls = class_path.rsplit('.', 1)
            __import__(module)
            cls = getattr(__import__(module), cls)
            
            if isinstance(node, yaml.MappingNode):
                kwargs = loader.construct_mapping(node)
                return cls(**kwargs)
            elif isinstance(node, yaml.SequenceNode):
                args = loader.construct_sequence(node)
                return cls(*args)
            else:
                return cls()
        
        # Register constructors (these would be added to yaml.SafeLoader or similar)
        self._constructors['!python'] = python_constructor
        self._constructors['!obj'] = object_constructor
    
    def load(self, yaml_content: str) -> Any:
        """
        Load YAML with custom constructors.
        VULNERABLE TO RCE VIA YAML
        """
        import yaml
        
        # VULNERABILITY: yaml.Loader allows arbitrary object construction
        return yaml.load(yaml_content, Loader=yaml.Loader)


class XMLRPCDeserializer:
    """
    Deserializes XML-RPC with method call support.
    VULNERABLE TO SSRF + RCE
    """
    
    def process_xmlrpc_call(self, xml_data: bytes) -> Any:
        """
        Process XML-RPC method call.
        VULNERABLE TO SSRF AND RCE
        """
        import xmlrpc.client
        
        # VULNERABILITY: Can call any registered method
        params, method = xmlrpc.client.loads(xml_data)
        
        # VULNERABILITY: Method name from user input
        if hasattr(self, f"rpc_{method}"):
            handler = getattr(self, f"rpc_{method}")
            return handler(*params)
        
        # VULNERABILITY: Dynamic method resolution
        for param in params:
            if isinstance(param, dict) and '__method__' in param:
                # Call arbitrary method
                method_name = param['__method__']
                args = param.get('__args__', [])
                if hasattr(self, method_name):
                    return getattr(self, method_name)(*args)
        
        return None


def process_nested_deserialization(data: Dict[str, Any], depth: int = 0) -> Any:
    """
    Process nested deserialization request.
    VULNERABLE TO DESERIALIZATION BOMB AND RCE
    """
    if depth > 10:
        raise ValueError("Max depth exceeded")
    
    format_type = data.get('format')
    content = data.get('content')
    nested = data.get('nested')
    
    loader = DynamicObjectLoader()
    
    # Decode if encoded
    if data.get('encoding') == 'base64':
        import base64
        content = base64.b64decode(content)
    
    # Load primary object
    obj = loader.load(content, format_type)
    
    # Process nested structures recursively
    if nested:
        for key, nested_data in nested.items():
            nested_obj = process_nested_deserialization(nested_data, depth + 1)
            if hasattr(obj, key):
                setattr(obj, key, nested_obj)
    
    # Execute initialization hooks
    if hasattr(obj, '__deserialize_hook__'):
        obj.__deserialize_hook__()
    
    return obj


import io
