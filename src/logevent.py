from datetime import datetime
import sys 

class LogEvent:
    def __init__(self, date: datetime.datetime, user: str , IP: str, success: bool):
        self.date = date 
        self.user = user
        self.IP = IP
        self.success = success

if len(sys.argv) > 2:
    print('Only provide the file name as the parameter')
    sys.exit(1)
elif len(sys.argv) <= 1:
    print("No arguements passed")
    sys.exit(1)

with open(sys.argv[1],'r',encoding='utf-8') as file:
    content = file.readlines()
    print(content[0])
