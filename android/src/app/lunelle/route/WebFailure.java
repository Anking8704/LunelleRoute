package app.lunelle.route;

import java.io.*;
import java.net.*;
import java.security.cert.CertificateException;
import java.util.Locale;
import javax.net.ssl.*;

final class WebFailure {
  enum Stage {
    DNS("域名解析"),
    TCP("连接服务器"),
    TLS("TLS 握手"),
    HTTP("等待网页响应");
    final String name;

    Stage(String name) {
      this.name = name;
    }
  }

  static String bootstrap(DohBootstrap.Error error, String provider) {
    switch (error) {
      case CAPTIVE: return "当前 Wi-Fi 需要认证登录，请先完成认证";
      case NO_NETWORK: return "没有可用物理网络，请检查 Wi-Fi 或移动数据";
      case CANCELLED: return "隐私 DNS 探测已取消";
      case CONFIG: return "隐私 DNS 配置更新失败，请重新连接";
      case UNREACHABLE:
        if ("cf".equals(provider)) return "隐私 DNS（Cloudflare）当前网络不可达，建议改用阿里公共 DNS 或关闭隐私 DNS";
        if ("ali".equals(provider)) return "隐私 DNS（阿里公共 DNS）当前网络不可达，建议改用 Cloudflare 或关闭隐私 DNS";
        return "隐私 DNS 加密端点均不可达，请切换网络或关闭隐私 DNS";
      default: return "";
    }
  }

  static String nodeDns(NodeDns.Failure failure) {
    if (failure == null) return "";
    switch (failure.kind) {
      case NO_NETWORK: return "没有可用物理网络，请检查 Wi-Fi 或移动数据";
      case CAPTIVE: return "当前 Wi-Fi 需要认证登录，请先完成认证";
      case RESOLVER: return "手机网络 DNS 解析器异常（代码 " + failure.code + "），请检查系统私人 DNS";
      case TIMEOUT: return "手机网络 DNS 查询超时，请检查私人 DNS 或切换网络";
      case BUSY: return "节点 DNS 查询繁忙，请稍后重试";
      case INVALID: return "节点 DNS 报文无效，请检查解析器设置";
      case NXDOMAIN: return "节点域名不存在（NXDOMAIN），请检查订阅";
      case NODATA: return "节点域名缺少所查类型的记录（NODATA），请检查地址类型";
      case SERVFAIL: return "手机网络 DNS 返回 SERVFAIL，请检查私人 DNS 或切换网络";
      default: return "手机网络 DNS 应答码 " + failure.code + "，请检查解析器设置";
    }
  }

  static String nodeReason(Throwable failure) {
    for (Throwable e = failure; e != null; e = e.getCause()) {
      if (e instanceof CertificateException || e instanceof SSLPeerUnverifiedException)
        return "证书验证失败";
      if (e instanceof UnknownHostException) return "域名解析失败";
      if (e instanceof SocketTimeoutException || e instanceof InterruptedIOException) return "连接超时";
      if (e instanceof ConnectException) return "无法建立连接";
    }
    String message =
        failure.getMessage() == null ? "" : failure.getMessage().toLowerCase(Locale.ROOT);
    if (message.contains("407")) return "本地测试代理认证失败";
    if (message.contains("502") || message.contains("503")) return "本地测试代理报告上游连接失败";
    if (failure instanceof SSLException
        || failure instanceof EOFException
        || message.contains("reset")
        || message.contains("end of stream")) return "HTTPS 连接中断";
    return "Google HTTPS 请求失败";
  }

  static String describe(Throwable failure, Stage stage) {
    boolean closed = false, timedOut = false, unknownHost = false, tls = false;
    for (Throwable e = failure; e != null; e = e.getCause()) {
      if (e instanceof CertificateException || e instanceof SSLPeerUnverifiedException)
        return "Google HTTPS 证书验证失败";
      unknownHost |= e instanceof UnknownHostException;
      timedOut |=
          e instanceof InterruptedIOException || e instanceof java.util.concurrent.TimeoutException;
      tls |= e instanceof SSLException;
      String message = e.getMessage() == null ? "" : e.getMessage().toLowerCase(Locale.ROOT);
      closed |=
          e instanceof EOFException
              || message.contains("connection reset")
              || message.contains("unexpected end of stream")
              || message.contains("connection closed")
              || message.contains("closed by peer")
              || message.contains("broken pipe");
    }
    if (timedOut) return "Google 检测超时 · " + stage.name;
    if (unknownHost) return "Google 域名解析失败";
    if (closed) return "Google 连接被中断 · " + stage.name;
    if (tls && stage == Stage.TLS) return "Google TLS 协商失败";
    return "Google 检测失败 · " + stage.name;
  }
}
