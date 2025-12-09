# ST-Network  
Network Security & Analysis Toolkit (Bash)

ST-Network, Linux üzerinde ağ güvenliği ve ağ yönetimi süreçlerini kolaylaştırmak için geliştirilmiş bir komut satırı aracıdır.  
Ağ trafiği analizinden SNMP keşfine, ARP spoof tespitinden brute-force kayıt incelemesine kadar birçok işlevi tek bir menüde toplar.

Bu araç, saha mühendisi, sistem yöneticisi, network uzmanı ve güvenlik odaklı ekipler için pratik bir yardımcıdır.

---

## Özellikler

### **1) ARP Spoof / MITM Tespiti**
- Gateway MAC adresini sürekli izler  
- Değişim olduğunda gerçek zamanlı uyarı  
- MITM girişimlerini tespit etmeye yönelik etkin yöntem  

---

### **2) Trafik Anomali Analizi (Mini IDS)**
- 200 paketlik hızlı tcpdump incelemesi  
- ARP / ICMP / SYN / DNS yoğunluğu incelemesi  
- Basit IDS benzeri anomali tespiti  
- Rapor çıktısı otomatik kayıt edilir  

---

### **3) DHCP Rogue Server Tespiti**
- DHCP broadcast testleri  
- Yetkisiz DHCP sunucularını tespit eder  
- Nmap tabanlı analiz  

---

### **4) SNMP Cihaz Tarayıcı (subnet)**
- SNMP v2c ile cihaz keşfi  
- sysName / sysDescr bilgisi çekme  
- CIDR formatında geniş tarama desteği  
- Yazıcı, switch, UPS, OT cihazları vb. tespit  

---

### **5) MAC – IP Listesi (ARP Tablosu)**
- ARP tablosunu okunabilir formatta listeler  
- IP – MAC – Interface bilgilerini toparlar  
- Ağdaki aktif cihaz haritasını çıkarmaya yardımcıdır  

---

### **6) Brute-force Deneme Analizi (auth.log)**
- SSH başarısız giriş denemelerini tarar  
- IP bazlı deneme sayısı raporlanır  
- Brute-force davranışlarını hızlı tespit eder  

---

### **7) Canlı Bant Genişliği Takibi**
- Gerçek zamanlı RX/TX ölçümleri  
- Seçilen arayüz üzerinde canlı grafiksel izleme  
- Trafik artışı ve ani yükselişleri inceleme  

---

### **8) OT / Özel Cihaz Taraması (nmap -sV)**
- OT cihazları, PLC, IoT, kamera, switch vb. servis taraması  
- Versiyon tespiti (-sV)  
- Güvenlik analizi için servis bilgisi toplama  

---

### **9) Gecikme & Jitter Monitörü**
- Belirlenen IP’ye sürekli ping testi  
- Anlık latency takibi  
- Jitter (milisaniye sapması) hesaplaması  
- Ağ stabilitesini ölçmek için ideal  

---

### **10) VLAN Bilgisi (SNMP)**
- Switch üzerinden SNMP ile VLAN isim & ID alma  
- Cihazın VLAN yapılandırmasını hızlıca görmek için geliştirilmiş ek modül  

---



