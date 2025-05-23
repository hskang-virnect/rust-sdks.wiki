유니티를 끈 상태여야 함.

https://github.com/livekit/client-sdk-unity
 링크에서 Release 된 SDK를 받아서 압축 해제.

version.ini 파일을 찾아서 수정 해야 함.
![image](https://github.com/user-attachments/assets/da2e02bc-ccf8-455e-9fb9-0b1c6344d0e6)

기존 태그 이름에 맞는 태그로 설정
Url 변경
ffi 버전이 맞지 않는 경우 해당 ffi 버전을 빌드해서 배포할 필요가 있음.(https://github.com/hskang-virnect/rust-sdks/wiki/LiveKit-Rust-sdks)
rust-sdks/livekit-ffi@0.12.20a : Virnect 사설 Root CA를 포함하여 빌드 됨. 인증서 무시하지 않음.

이후 install.py 실행.
![image](https://github.com/user-attachments/assets/6e314d47-a6de-452e-aa04-37384cdae219)