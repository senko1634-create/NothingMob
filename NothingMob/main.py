from kivy.app import App
from kivy.uix.boxlayout import BoxLayout
from kivy.uix.gridlayout import GridLayout
from kivy.uix.scrollview import ScrollView
from kivy.uix.textinput import TextInput
from kivy.uix.button import Button
from kivy.uix.label import Label
from kivy.uix.popup import Popup
from kivy.core.window import Window
from kivy.clock import Clock
from kivy.graphics import Color, Rectangle, RoundedRectangle
from kivy.utils import get_color_from_hex
from kivy.metrics import dp
import threading
import socket
import json
import binascii
import os
import queue
from datetime import datetime

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import dh
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend

def generate_key_pair(parameters):
    private_key = parameters.generate_private_key()
    public_key = private_key.public_key()
    return private_key, public_key

def generate_shared_secret(private_key, peer_public_key):
    shared_key = private_key.exchange(peer_public_key)
    derived_key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=b'handshake data',
        backend=default_backend()
    ).derive(shared_key)
    return derived_key

def encrypt_message(key, plaintext):
    iv = os.urandom(12)
    cipher = Cipher(algorithms.AES(key), modes.GCM(iv), backend=default_backend())
    encryptor = cipher.encryptor()
    ciphertext = encryptor.update(plaintext.encode('utf-8')) + encryptor.finalize()
    return iv + encryptor.tag + ciphertext

def decrypt_message(key, encrypted_data):
    iv = encrypted_data[:12]
    tag = encrypted_data[12:28]
    ciphertext = encrypted_data[28:]
    cipher = Cipher(algorithms.AES(key), modes.GCM(iv, tag), backend=default_backend())
    decryptor = cipher.decryptor()
    plaintext = decryptor.update(ciphertext) + decryptor.finalize()
    return plaintext.decode('utf-8')

class ChatBubble(BoxLayout):
    def __init__(self, text, time, is_own=False, **kwargs):
        super().__init__(**kwargs)
        self.orientation = 'vertical'
        self.size_hint_y = None
        self.height = dp(60)
        self.padding = [dp(10), dp(5)]
        
        with self.canvas.before:
            Color(0.2, 0.2, 0.2, 1) if is_own else Color(0.1, 0.1, 0.1, 1)
            self.rect = RoundedRectangle(pos=self.pos, size=self.size, radius=[dp(10)])
        
        self.bind(pos=self.update_rect, size=self.update_rect)
        
        msg_label = Label(
            text=text,
            size_hint_y=0.7,
            color=(1, 1, 1, 1),
            halign='left' if not is_own else 'right',
            valign='middle',
            text_size=(Window.width - dp(100), None)
        )
        msg_label.bind(texture_size=msg_label.setter('size'))
        self.add_widget(msg_label)
        
        time_label = Label(
            text=time,
            size_hint_y=0.3,
            color=(0.5, 0.5, 0.5, 1),
            halign='right',
            valign='bottom',
            font_size='10sp'
        )
        self.add_widget(time_label)
    
    def update_rect(self, instance, value):
        self.rect.pos = instance.pos
        self.rect.size = instance.size

class ChatScreen(BoxLayout):
    def __init__(self, username, server_host, server_port, **kwargs):
        super().__init__(**kwargs)
        self.username = username
        self.server_host = server_host
        self.server_port = server_port
        self.orientation = 'vertical'
        self.padding = 0
        self.spacing = 0
        
        self.socket = None
        self.connected = False
        self.shared_keys = {}
        self.msg_queue = queue.Queue()
        
        parameters = dh.generate_parameters(generator=2, key_size=2048, backend=default_backend())
        self.private_key, self.public_key = generate_key_pair(parameters)
        
        self.setup_ui()
        self.connect_to_server()
        Clock.schedule_interval(self.check_queue, 0.1)
    
    def setup_ui(self):
        with self.canvas.before:
            Color(0, 0, 0, 1)
            self.rect = Rectangle(pos=self.pos, size=self.size)
        self.bind(pos=self.update_rect, size=self.update_rect)
        
        header = BoxLayout(size_hint_y=0.08, height=dp(50), padding=[dp(10), 0])
        with header.canvas.before:
            Color(0.1, 0.1, 0.1, 1)
            header.rect = Rectangle(pos=header.pos, size=header.size)
        header.bind(pos=self.update_header_rect, size=self.update_header_rect)
        
        title = Label(
            text='NOTHING',
            color=(1, 1, 1, 1),
            font_size='18sp',
            bold=True,
            size_hint_x=0.5,
            halign='left'
        )
        header.add_widget(title)
        
        self.status_indicator = Label(
            text='●',
            color=(0.5, 0.5, 0.5, 1),
            font_size='20sp',
            size_hint_x=0.1
        )
        header.add_widget(self.status_indicator)
        
        self.add_widget(header)
        
        scroll = ScrollView(size_hint_y=0.77)
        self.messages_layout = BoxLayout(
            orientation='vertical',
            size_hint_y=None,
            padding=[dp(10), dp(10)],
            spacing=dp(5)
        )
        self.messages_layout.bind(minimum_height=self.messages_layout.setter('height'))
        scroll.add_widget(self.messages_layout)
        self.add_widget(scroll)
        
        input_area = BoxLayout(
            orientation='vertical',
            size_hint_y=0.15,
            padding=[dp(10), dp(5)],
            spacing=dp(5)
        )
        with input_area.canvas.before:
            Color(0.05, 0.05, 0.05, 1)
            input_area.rect = Rectangle(pos=input_area.pos, size=input_area.size)
        input_area.bind(pos=self.update_input_rect, size=self.update_input_rect)
        
        recipient_box = BoxLayout(size_hint_y=0.3, spacing=dp(5))
        recipient_label = Label(
            text='Кому:',
            size_hint_x=0.15,
            color=(1, 1, 1, 1)
        )
        recipient_box.add_widget(recipient_label)
        
        self.recipient_input = TextInput(
            text='friend',
            multiline=False,
            background_color=(0.2, 0.2, 0.2, 1),
            foreground_color=(1, 1, 1, 1),
            size_hint_x=0.85
        )
        recipient_box.add_widget(self.recipient_input)
        input_area.add_widget(recipient_box)
        
        message_box = BoxLayout(size_hint_y=0.7, spacing=dp(5))
        self.message_input = TextInput(
            multiline=True,
            background_color=(0.2, 0.2, 0.2, 1),
            foreground_color=(1, 1, 1, 1),
            size_hint_x=0.8
        )
        message_box.add_widget(self.message_input)
        
        send_btn = Button(
            text='→',
            background_color=(1, 1, 1, 1),
            color=(0, 0, 0, 1),
            size_hint_x=0.2,
            font_size='18sp'
        )
        send_btn.bind(on_press=self.send_message)
        message_box.add_widget(send_btn)
        input_area.add_widget(message_box)
        
        self.add_widget(input_area)
        
        self.add_message('system', f'Добро пожаловать, {self.username}')
        self.add_message('system', f'Подключение к {self.server_host}:{self.server_port}...')
    
    def update_rect(self, instance, value):
        self.rect.pos = instance.pos
        self.rect.size = instance.size
    
    def update_header_rect(self, instance, value):
        instance.rect.pos = instance.pos
        instance.rect.size = instance.size
    
    def update_input_rect(self, instance, value):
        instance.rect.pos = instance.pos
        instance.rect.size = instance.size
    
    def add_message(self, sender, text):
        if sender == 'system':
            msg_label = Label(
                text=text,
                size_hint_y=None,
                height=dp(30),
                color=(0.5, 0.5, 0.5, 1),
                font_size='12sp'
            )
            self.messages_layout.add_widget(msg_label)
        else:
            time_str = datetime.now().strftime('%H:%M')
            is_own = (sender == self.username)
            bubble = ChatBubble(
                text=text,
                time=time_str,
                is_own=is_own
            )
            
            container = BoxLayout(
                orientation='horizontal',
                size_hint_y=None,
                height=bubble.height
            )
            if is_own:
                container.add_widget(BoxLayout(size_hint_x=0.3))
                container.add_widget(bubble)
            else:
                container.add_widget(bubble)
                container.add_widget(BoxLayout(size_hint_x=0.3))
            
            self.messages_layout.add_widget(container)
        
        Clock.schedule_once(lambda dt: setattr(self.messages_layout.parent, 'scroll_y', 0), 0.1)
    
    def connect_to_server(self):
        def connect():
            try:
                self.socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                self.socket.settimeout(3)
                self.socket.connect((self.server_host, self.server_port))
                
                public_key_bytes = self.public_key.public_bytes(
                    encoding=serialization.Encoding.PEM,
                    format=serialization.PublicFormat.SubjectPublicKeyInfo
                )
                handshake = {
                    'username': self.username,
                    'public_key': public_key_bytes.hex()
                }
                self.socket.send(json.dumps(handshake).encode('utf-8'))
                
                response = self.socket.recv(1024).decode('utf-8')
                if json.loads(response)['status'] == 'ok':
                    self.connected = True
                    Clock.schedule_once(lambda dt: self.set_status(True))
                    Clock.schedule_once(lambda dt: self.add_message('system', '✓ Подключено к серверу'))
                    threading.Thread(target=self.receive_messages, daemon=True).start()
                else:
                    Clock.schedule_once(lambda dt: self.add_message('system', '✗ Ошибка авторизации'))
                    
            except socket.timeout:
                Clock.schedule_once(lambda dt: self.add_message('system', '✗ Таймаут подключения'))
            except ConnectionRefusedError:
                Clock.schedule_once(lambda dt: self.add_message('system', '✗ Сервер недоступен'))
            except Exception as e:
                Clock.schedule_once(lambda dt: self.add_message('system', f'✗ Ошибка: {str(e)}'))
        
        threading.Thread(target=connect, daemon=True).start()
    
    def set_status(self, connected):
        self.status_indicator.color = (0, 1, 0, 1) if connected else (0.5, 0.5, 0.5, 1)
    
    def receive_messages(self):
        while self.connected:
            try:
                data = self.socket.recv(4096).decode('utf-8')
                if not data:
                    break
                
                msg = json.loads(data)
                from_user = msg['from']
                encrypted_hex = msg['data']
                encrypted_bytes = binascii.unhexlify(encrypted_hex)
                
                if from_user in self.shared_keys:
                    plaintext = decrypt_message(self.shared_keys[from_user], encrypted_bytes)
                    self.msg_queue.put({'from': from_user, 'text': plaintext})
                else:
                    self.msg_queue.put({
                        'from': 'system',
                        'text': f'⚠ Сообщение от {from_user}, но нет ключа'
                    })
            except Exception as e:
                break
    
    def send_message(self, instance):
        text = self.message_input.text.strip()
        recipient = self.recipient_input.text.strip()
        
        if not text or not recipient:
            return
        
        if recipient not in self.shared_keys:
            self.add_message('system', f'⚠ Нет ключа для {recipient}')
            return
        
        try:
            key = self.shared_keys[recipient]
            encrypted_bytes = encrypt_message(key, text)
            encrypted_hex = binascii.hexlify(encrypted_bytes).decode('utf-8')
            
            message = {
                'to': recipient,
                'data': encrypted_hex
            }
            self.socket.send(json.dumps(message).encode('utf-8'))
            
            self.add_message(self.username, text)
            self.message_input.text = ''
            
        except Exception as e:
            self.add_message('system', f'✗ Ошибка: {e}')
    
    def check_queue(self, dt):
        try:
            while True:
                msg = self.msg_queue.get_nowait()
                self.add_message(msg['from'], msg['text'])
        except queue.Empty:
            pass

class LoginScreen(BoxLayout):
    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self.orientation = 'vertical'
        self.padding = [dp(30), dp(50), dp(30), dp(30)]
        self.spacing = dp(15)
        
        with self.canvas.before:
            Color(0, 0, 0, 1)
            self.rect = Rectangle(pos=self.pos, size=self.size)
        self.bind(pos=self.update_rect, size=self.update_rect)
        
        title = Label(
            text='NOTHING',
            font_size='32sp',
            color=(1, 1, 1, 1),
            bold=True,
            size_hint_y=0.2
        )
        self.add_widget(title)
        
        subtitle = Label(
            text='secure messenger',
            font_size='14sp',
            color=(0.5, 0.5, 0.5, 1),
            size_hint_y=0.1
        )
        self.add_widget(subtitle)
        
        self.add_widget(Label(size_hint_y=0.1))
        
        name_label = Label(
            text='Имя',
            color=(1, 1, 1, 1),
            halign='left',
            size_hint_y=0.05
        )
        name_label.bind(size=name_label.setter('text_size'))
        self.add_widget(name_label)
        
        self.name_input = TextInput(
            text='user',
            multiline=False,
            background_color=(0.2, 0.2, 0.2, 1),
            foreground_color=(1, 1, 1, 1),
            size_hint_y=0.07
        )
        self.add_widget(self.name_input)
        
        server_label = Label(
            text='Сервер (IP:порт)',
            color=(1, 1, 1, 1),
            halign='left',
            size_hint_y=0.05
        )
        server_label.bind(size=server_label.setter('text_size'))
        self.add_widget(server_label)
        
        self.server_input = TextInput(
            text='127.0.0.1:8888',
            multiline=False,
            background_color=(0.2, 0.2, 0.2, 1),
            foreground_color=(1, 1, 1, 1),
            size_hint_y=0.07
        )
        self.add_widget(self.server_input)
        
        self.add_widget(Label(size_hint_y=0.1))
        
        login_btn = Button(
            text='ВОЙТИ',
            background_color=(1, 1, 1, 1),
            color=(0, 0, 0, 1),
            size_hint_y=0.08,
            font_size='16sp',
            bold=True
        )
        login_btn.bind(on_press=self.login)
        self.add_widget(login_btn)
        
        self.status = Label(
            text='',
            color=(0.5, 0.5, 0.5, 1),
            size_hint_y=0.1
        )
        self.add_widget(self.status)
    
    def update_rect(self, instance, value):
        self.rect.pos = instance.pos
        self.rect.size = instance.size
    
    def login(self, instance):
        username = self.name_input.text.strip()
        server = self.server_input.text.strip()
        
        if not username:
            self.status.text = 'Введите имя'
            return
        
        try:
            if ':' in server:
                host, port = server.split(':')
                port = int(port)
            else:
                host = server
                port = 8888
            
            app = NothingApp.get_running_app()
            app.show_chat(username, host, port)
            
        except Exception as e:
            self.status.text = f'Ошибка: {e}'

class NothingApp(App):
    def build(self):
        Window.clearcolor = (0, 0, 0, 1)
        return LoginScreen()
    
    def show_chat(self, username, host, port):
        chat_screen = ChatScreen(username, host, port)
        self.root.clear_widgets()
        self.root.add_widget(chat_screen)

if __name__ == '__main__':
    NothingApp().run()